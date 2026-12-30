package facility

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

// HandleSSH serves the UPS/PDU CLI or Asterisk/VoIP CLI over SSH (:22).
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	opts := sshserver.ServerOptions{
		ServerVersion: st.SSH.ServerVersion,
		NoClientAuth:  st.Username == "" && st.Password == "",
		RawExec:       true,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if st.Username != "" && c.User() != st.Username {
				return nil, fmt.Errorf("invalid username %q", c.User())
			}
			if st.Password != "" && string(pass) != st.Password {
				return nil, fmt.Errorf("invalid password")
			}
			return &ssh.Permissions{}, nil
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "warn", "ssh",
				fmt.Sprintf("SSH authentication failed for user %q via %s", user, method),
				map[string]any{
					"profile":     st.Profile,
					"username":    user,
					"method":      method,
					"remote_addr": remoteAddr,
				},
			)
		},
		OnAuthSuccess: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "info", "ssh",
				fmt.Sprintf("SSH login succeeded for user %q via %s", user, method),
				map[string]any{
					"profile":     st.Profile,
					"username":    user,
					"method":      method,
					"remote_addr": remoteAddr,
				},
			)
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = st.Username
		}
		if st.Category == CategoryPower {
			return &powerCLISession{twin: t, user: user}
		}
		return &voipCLISession{twin: t, user: user}
	})
}

// -----------------------------------------------------------------------------
// UPS / Smart PDU SSH CLI
// -----------------------------------------------------------------------------

type powerCLISession struct {
	twin *Twin
	user string
}

func (s *powerCLISession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return fmt.Sprintf("%s %s (%s) Command Line Interface\nSerial: %s | Hostname: %s",
		st.Manufacturer, st.Model, st.AgentVersion, st.Serial, st.Hostname)
}

func (s *powerCLISession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return st.effectiveProfile().DefaultPrompt
}

func (s *powerCLISession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}
	fields := strings.Fields(trimmed)
	cmd := strings.ToLower(fields[0])

	switch cmd {
	case "exit", "quit", "bye", "logout":
		return "Connection Closed - Bye", true

	case "help", "?":
		return "Commands: status, detstatus, upsabout, olstatus, olon <n>, oloff <n>, olreboot <n>, exit", false

	case "status", "detstatus":
		return s.renderStatus(ctx), false

	case "upsabout", "about":
		return s.renderAbout(ctx), false

	case "olstatus":
		return s.renderOutletStatus(ctx), false

	case "olon", "oloff", "olreboot", "olcycle":
		if len(fields) < 2 {
			return fmt.Sprintf("E102: Parameter Error - usage: %s <outlet_id>", cmd), false
		}
		id, err := strconv.Atoi(fields[1])
		if err != nil || id <= 0 {
			return fmt.Sprintf("E102: Invalid outlet id %q", fields[1]), false
		}
		action := strings.TrimPrefix(cmd, "ol")
		updated, power, err := s.twin.mutateOutlet(ctx, id, action, "ssh", s.user)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return fmt.Sprintf("E104: Outlet %d not found", id), false
			}
			return "E101: " + err.Error(), false
		}
		return fmt.Sprintf("E000: Success\nOutlet %d (%s): state=%s amps=%.2fA watts=%.1fW (Total: %.1fW / %d%% load)",
			updated.ID, updated.Name, strings.ToUpper(updated.State), updated.Amps, updated.Watts, power.TotalWatts, power.OutputLoadPct), false

	default:
		return fmt.Sprintf("E101: Command Not Found: %s", fields[0]), false
	}
}

func (s *powerCLISession) renderStatus(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	p := st.Power
	var b strings.Builder
	b.WriteString("E000: Success\n")
	fmt.Fprintf(&b, "Model:             %s\n", st.Model)
	fmt.Fprintf(&b, "Status of UPS:     %s\n", p.OutputStatusText)
	fmt.Fprintf(&b, "Input Voltage:     %d VAC (%d Hz)\n", p.InputLineVoltage, p.InputFrequencyHz)
	fmt.Fprintf(&b, "Output Voltage:    %d VAC (%d Hz)\n", p.OutputVoltage, p.OutputFrequencyHz)
	fmt.Fprintf(&b, "Output Load:       %d%% (%.1f W / %.2f A)\n", p.OutputLoadPct, p.TotalWatts, p.TotalAmps)
	if st.Kind == "ups" {
		fmt.Fprintf(&b, "Battery Capacity:  %d%%\n", p.BatteryCapacity)
		fmt.Fprintf(&b, "Runtime Remaining: %d min\n", p.BatteryRunTimeMins)
		fmt.Fprintf(&b, "Internal Temp:     %d C\n", p.BatteryTempC)
	}
	fmt.Fprintf(&b, "Switched Outlets:  %d", len(st.Outlets))
	return b.String()
}

func (s *powerCLISession) renderAbout(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"E000: Success",
		fmt.Sprintf("Manufacturer:      %s", st.Manufacturer),
		fmt.Sprintf("Model:             %s", st.Model),
		fmt.Sprintf("Serial Number:     %s", st.Serial),
		fmt.Sprintf("Firmware Revision: %s", st.Firmware),
		fmt.Sprintf("Management Agent:  %s", st.AgentVersion),
		fmt.Sprintf("Rated Capacity:    %d VA / %d W", st.Power.RatedVA, st.Power.RatedWatts),
	}, "\n")
}

func (s *powerCLISession) renderOutletStatus(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	b.WriteString("E000: Success\n")
	fmt.Fprintf(&b, "%-4s %-34s %-6s %8s %8s\n", "ID", "Name", "State", "Amps", "Watts")
	for _, o := range st.Outlets {
		fmt.Fprintf(&b, "%-4d %-34s %-6s %7.2fA %7.1fW\n",
			o.ID, o.Name, strings.ToUpper(o.State), o.Amps, o.Watts)
	}
	fmt.Fprintf(&b, "Total Draw: %.2fA / %.1fW (%d%% load)", st.Power.TotalAmps, st.Power.TotalWatts, st.Power.OutputLoadPct)
	return b.String()
}

// -----------------------------------------------------------------------------
// Asterisk / VoIP SSH CLI
// -----------------------------------------------------------------------------

type voipCLISession struct {
	twin *Twin
	user string
}

func (s *voipCLISession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	if st.Profile == ProfileAsteriskPBX {
		return fmt.Sprintf("Connected to %s currently running on %s (pid = 1420)", st.Firmware, st.Hostname)
	}
	return fmt.Sprintf("%s (%s) Command Line Interface on %s", st.Model, st.Firmware, st.Hostname)
}

func (s *voipCLISession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	if st.Profile == ProfileAsteriskPBX {
		return fmt.Sprintf("%s*CLI> ", st.Hostname)
	}
	return st.effectiveProfile().DefaultPrompt
}

func (s *voipCLISession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	// Support `asterisk -rx "<cli command>"` wrapper commonly used over SSH exec.
	if strings.HasPrefix(strings.ToLower(trimmed), "asterisk -rx ") {
		inner := strings.TrimSpace(trimmed[len("asterisk -rx "):])
		inner = strings.Trim(inner, `"'`)
		trimmed = inner
	}

	low := strings.ToLower(trimmed)
	switch {
	case low == "exit" || low == "quit" || low == "logout":
		return "Asterisk cleanly ending (0).", true

	case low == "help" || low == "?":
		return "Commands: core show version, sip show peers, pjsip show endpoints, core show channels, sip show registry, exit", false

	case low == "core show version" || low == "show version":
		return s.renderVersion(ctx), false

	case low == "sip show peers":
		return s.renderSIPPeers(ctx), false

	case low == "pjsip show endpoints" || low == "show phones":
		return s.renderPJSIPEndpoints(ctx), false

	case low == "core show channels" || low == "show calls":
		return s.renderChannels(ctx), false

	case low == "sip show registry":
		return s.renderRegistry(ctx), false

	default:
		return fmt.Sprintf("No such command '%s' (type 'help' for commands)", trimmed), false
	}
}

func (s *voipCLISession) renderVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	uptime := time.Since(s.twin.startedAt).Round(time.Second)
	return fmt.Sprintf("%s built by simverse @ %s on x86_64 running Linux\nModel: %s | Agent: %s | SIP Server: %s\nSystem uptime: %s",
		st.Firmware, st.Hostname, st.Model, st.AgentVersion, st.SIPServer, uptime)
}

func (s *voipCLISession) renderSIPPeers(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "%-16s %-28s %-14s %-32s\n", "Name/username", "Contact", "Status", "User-Agent")
	reg := 0
	for _, ext := range st.Extensions {
		status := "UNREACHABLE"
		if ext.Registered || strings.EqualFold(ext.Status, "registered") {
			status = "OK (12 ms)"
			reg++
		}
		contact := ext.Contact
		if contact == "" {
			contact = "(Unspecified)"
		}
		ua := ext.UserAgent
		if ua == "" {
			ua = "-"
		}
		fmt.Fprintf(&b, "%-16s %-28s %-14s %-32s\n", ext.Extension, contact, status, ua)
	}
	fmt.Fprintf(&b, "%d sip peers [Monitored: %d online, %d offline]", len(st.Extensions), reg, len(st.Extensions)-reg)
	return b.String()
}

func (s *voipCLISession) renderPJSIPEndpoints(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	b.WriteString("Endpoint:  <Endpoint/CID.....................................>  <State.....>  <Channels.>\n")
	b.WriteString("==========================================================================================\n")
	for _, ext := range st.Extensions {
		state := "Unavailable"
		if ext.Registered || strings.EqualFold(ext.Status, "registered") {
			state = "Not in use"
		}
		fmt.Fprintf(&b, "Endpoint:  %-50s  %-12s  0 of inf\n",
			fmt.Sprintf("%s/%s", ext.Extension, ext.DisplayName), state)
		if ext.Contact != "" {
			fmt.Fprintf(&b, "  Contact:  %s  Avail\n", ext.Contact)
		}
	}
	fmt.Fprintf(&b, "Objects found: %d", len(st.Extensions))
	return b.String()
}

func (s *voipCLISession) renderChannels(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "%-24s %-22s %-22s %-12s\n", "Channel (Call-ID)", "Caller", "Callee", "State")
	active := 0
	for _, c := range st.Calls {
		if strings.EqualFold(c.State, "active") || strings.EqualFold(c.State, "established") {
			active++
			fmt.Fprintf(&b, "%-24s %-22s %-22s %-12s\n", c.CallID, c.Caller, c.Callee, c.State)
		}
	}
	fmt.Fprintf(&b, "%d active channels\n%d active calls\n%d calls processed", active, active, len(st.Calls))
	return b.String()
}

func (s *voipCLISession) renderRegistry(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return fmt.Sprintf("SIP Server: %s | Registered Extensions: %d / %d",
		st.SIPServer, st.registeredExtensionCount(), len(st.Extensions))
}
