package bmc

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

// HandleSSH serves the vendor-flavored BMC SSH CLI (:22/tcp), supporting both
// interactive sessions and single-command exec (`racadm ...`, `show /system1`, etc.).
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	prof := st.effectiveProfile()

	opts := sshserver.ServerOptions{
		ServerVersion: prof.SSHVersion,
		RawExec:       true,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()
			if _, ok := cur.authenticateUser(c.User(), string(pass)); !ok {
				return nil, fmt.Errorf("invalid credentials for %q", c.User())
			}
			return &ssh.Permissions{}, nil
		},
		OnAuthSuccess: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "info", "ssh",
				fmt.Sprintf("BMC SSH login succeeded for user %q", user),
				map[string]any{
					"user":        user,
					"method":      method,
					"remote_addr": remoteAddr,
				})
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "warn", "ssh",
				fmt.Sprintf("BMC SSH authentication failed for user %q", user),
				map[string]any{
					"user":        user,
					"method":      method,
					"remote_addr": remoteAddr,
				})
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = prof.DefaultUser
		}
		return &bmcCLISession{
			twin:    t,
			user:    user,
			prompt:  prof.SSHPrompt,
			banner:  prof.SSHBanner,
			profile: prof.ID,
		}
	})
}

type bmcCLISession struct {
	twin    *Twin
	user    string
	prompt  string
	banner  string
	profile string
}

func (s *bmcCLISession) Banner() string { return s.banner }
func (s *bmcCLISession) Prompt() string { return s.prompt }

func (s *bmcCLISession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	fields := strings.Fields(trimmed)
	low := strings.ToLower(trimmed)
	cmd := strings.ToLower(fields[0])

	switch {
	case cmd == "exit" || cmd == "quit" || cmd == "logout":
		return "Logging out.", true

	case cmd == "help" || cmd == "?":
		return strings.Join([]string{
			"Available BMC CLI commands:",
			"  racadm getsysinfo                          Display BMC and host system information",
			"  racadm serveraction powerstatus            Show current host power state",
			"  racadm serveraction powerup                Power on host system",
			"  racadm serveraction powerdown              Power off host system",
			"  racadm serveraction powercycle             Power cycle host system",
			"  racadm serveraction hardreset              Force restart host system",
			"  racadm serveraction graceshutdown          Gracefully shut down host system",
			"  racadm getsel                              Display System Event Log entries",
			"  racadm clrsel                              Clear System Event Log",
			"  show /system1                              SMASH-CLP system properties",
			"  power [status|on|off|cycle|reset]          View or control host power",
			"  start /system1 | stop /system1 | reset /system1",
			"  version                                    Display BMC and BIOS versions",
			"  help                                       Show this help message",
			"  exit                                       Close SSH session",
		}, "\n"), false

	case cmd == "version":
		return s.renderVersion(ctx), false

	case cmd == "racadm":
		return s.execRacadm(ctx, fields[1:]), false

	case cmd == "show":
		return s.execShow(ctx, fields[1:]), false

	case cmd == "power":
		return s.execPower(ctx, fields[1:]), false

	case low == "start /system1":
		return s.runPowerAction(ctx, "On"), false

	case low == "stop /system1":
		return s.runPowerAction(ctx, "ForceOff"), false

	case low == "reset /system1":
		return s.runPowerAction(ctx, "PowerCycle"), false

	default:
		return fmt.Sprintf("ERROR: Unknown command %q. Type 'help' for supported commands.", trimmed), false
	}
}

func (s *bmcCLISession) execRacadm(ctx context.Context, args []string) string {
	if len(args) == 0 {
		return "Usage: racadm <getsysinfo|serveraction|getsel|clrsel>"
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "getsysinfo":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return strings.Join([]string{
			"RAC Information:",
			fmt.Sprintf("RAC Date/Time           = %s", st.SELEntriesLastOrNow()),
			fmt.Sprintf("Firmware Version        = %s", st.FirmwareVersion),
			fmt.Sprintf("BMC Model               = %s", st.BMCName),
			fmt.Sprintf("IPv4 Address            = %s", s.twin.ip.String()),
			fmt.Sprintf("MAC Address             = %s", st.MACAddress),
			"",
			"System Information:",
			fmt.Sprintf("System Model            = %s", st.Model),
			fmt.Sprintf("System Manufacturer     = %s", st.Manufacturer),
			fmt.Sprintf("Service Tag / Serial    = %s", st.SerialNumber),
			fmt.Sprintf("Host Name               = %s", st.Hostname),
			fmt.Sprintf("BIOS Version            = %s", st.BiosVersion),
			fmt.Sprintf("Power Status            = %s", strings.ToUpper(st.PowerState)),
			fmt.Sprintf("System Health           = %s", st.Health),
		}, "\n")

	case "serveraction":
		if len(args) < 2 {
			return "Usage: racadm serveraction <powerstatus|powerup|powerdown|powercycle|hardreset|graceshutdown>"
		}
		action := strings.ToLower(args[1])
		switch action {
		case "powerstatus":
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			s.twin.mu.Unlock()
			return fmt.Sprintf("Server power status: %s", strings.ToUpper(st.PowerState))
		case "powerup":
			return s.runPowerAction(ctx, "On")
		case "powerdown":
			return s.runPowerAction(ctx, "ForceOff")
		case "graceshutdown":
			return s.runPowerAction(ctx, "GracefulShutdown")
		case "powercycle":
			return s.runPowerAction(ctx, "PowerCycle")
		case "hardreset":
			return s.runPowerAction(ctx, "ForceRestart")
		default:
			return fmt.Sprintf("ERROR: Invalid serveraction %q", args[1])
		}

	case "getsel":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		if len(st.SELEntries) == 0 {
			return "System Event Log is empty."
		}
		lines := make([]string, 0, len(st.SELEntries))
		for _, e := range st.SELEntries {
			lines = append(lines, fmt.Sprintf("Record %s | %s | %s | %s", e.ID, e.Created, e.Severity, e.Message))
		}
		return strings.Join(lines, "\n")

	case "clrsel":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		cleared := len(st.SELEntries)
		st.SELEntries = []SELEntry{}
		_ = s.twin.saveStateLocked(ctx, st)
		s.twin.mu.Unlock()
		s.twin.emitTelemetry("security", "warn", "ssh",
			fmt.Sprintf("BMC System Event Log (SEL) cleared via SSH by %s (%d entries removed)", s.user, cleared),
			map[string]any{"action": "racadm clrsel", "actor": s.user, "cleared_count": cleared})
		return "System Event Log cleared successfully."

	default:
		return fmt.Sprintf("ERROR: Unsupported racadm subcommand %q", args[0])
	}
}

func (s *bmcCLISession) execShow(ctx context.Context, args []string) string {
	target := "/system1"
	if len(args) > 0 {
		target = strings.ToLower(strings.TrimSpace(args[0]))
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch target {
	case "/system1", "system1":
		enabledState := "enabled"
		if st.PowerState == "Off" {
			enabledState = "disabled"
		}
		return strings.Join([]string{
			"/system1",
			"  Targets",
			"    bootconfig1",
			"    log1",
			"    sensors",
			"  Properties",
			fmt.Sprintf("    name=%s", st.Model),
			fmt.Sprintf("    manufacturer=%s", st.Manufacturer),
			fmt.Sprintf("    serialnumber=%s", st.SerialNumber),
			fmt.Sprintf("    hostname=%s", st.Hostname),
			fmt.Sprintf("    enabledstate=%s", enabledState),
			fmt.Sprintf("    powerstate=%s", st.PowerState),
			fmt.Sprintf("    healthstate=%s", st.Health),
			fmt.Sprintf("    biosversion=%s", st.BiosVersion),
			fmt.Sprintf("    bmcmodel=%s", st.BMCName),
			fmt.Sprintf("    fwversion=%s", st.FirmwareVersion),
			fmt.Sprintf("    bootoverride=%s/%s", st.Boot.Enabled, st.Boot.Target),
			"  Verbs",
			"    cd version exit show start stop reset",
		}, "\n")
	default:
		return fmt.Sprintf("ERROR: Invalid target %q (try: show /system1)", target)
	}
}

func (s *bmcCLISession) execPower(ctx context.Context, args []string) string {
	if len(args) == 0 || strings.EqualFold(args[0], "status") {
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Server power is currently: %s", strings.ToUpper(st.PowerState))
	}
	switch strings.ToLower(args[0]) {
	case "on":
		return s.runPowerAction(ctx, "On")
	case "off":
		return s.runPowerAction(ctx, "ForceOff")
	case "cycle":
		return s.runPowerAction(ctx, "PowerCycle")
	case "reset":
		return s.runPowerAction(ctx, "ForceRestart")
	default:
		return fmt.Sprintf("Usage: power [status|on|off|cycle|reset]")
	}
}

func (s *bmcCLISession) runPowerAction(ctx context.Context, resetType string) string {
	state, err := s.twin.applyPowerAction(ctx, resetType, "ssh", s.user)
	if err != nil {
		return "ERROR: " + err.Error()
	}
	return fmt.Sprintf("Server power operation (%s) successful. PowerState: %s", resetType, strings.ToUpper(state))
}

func (s *bmcCLISession) renderVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return strings.Join([]string{
		fmt.Sprintf("Manufacturer     : %s", st.Manufacturer),
		fmt.Sprintf("Model            : %s", st.Model),
		fmt.Sprintf("BMC              : %s", st.BMCName),
		fmt.Sprintf("Firmware Version : %s", st.FirmwareVersion),
		fmt.Sprintf("BIOS Version     : %s", st.BiosVersion),
		fmt.Sprintf("Serial Number    : %s", st.SerialNumber),
	}, "\n")
}

func (s DeviceState) SELEntriesLastOrNow() string {
	if n := len(s.SELEntries); n > 0 && s.SELEntries[n-1].Created != "" {
		return s.SELEntries[n-1].Created
	}
	return "N/A"
}
