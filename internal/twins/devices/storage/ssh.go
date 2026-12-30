package storage

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

// HandleSSH implements core.DeviceTwin via internal/sshserver.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.serviceEnabled("ssh") {
		if conn != nil {
			_ = conn.Close()
		}
		return fmt.Errorf("ssh is not enabled on storage device %s", t.id)
	}

	p := st.effectiveProfile()
	opts := sshserver.ServerOptions{
		ServerVersion: p.SSHServerBanner,
		NoClientAuth:  !st.isAuthRequired(),
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()

			if !cur.isAuthRequired() {
				return &ssh.Permissions{}, nil
			}
			if subtle.ConstantTimeCompare([]byte(c.User()), []byte(cur.Username)) != 1 ||
				subtle.ConstantTimeCompare(pass, []byte(cur.Password)) != 1 {
				return nil, fmt.Errorf("invalid credentials")
			}
			return &ssh.Permissions{}, nil
		},
		OnAuthSuccess: func(user, method, remoteAddr string) {
			t.emitEvent("auth", "info", "ssh", fmt.Sprintf("SSH login succeeded for %s", user), map[string]any{
				"username":    user,
				"method":      method,
				"remote_addr": remoteAddr,
			})
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.emitEvent("auth", "warn", "ssh", fmt.Sprintf("SSH login failed for %s", user), map[string]any{
				"username":    user,
				"method":      method,
				"remote_addr": remoteAddr,
			})
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = st.Username
		}
		if st.Profile == "synology_nas" {
			return &synologySession{twin: t, user: user}
		}
		return &ontapSession{twin: t, user: user}
	})
}

type ontapSession struct {
	twin *Twin
	user string
}

func (s *ontapSession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return fmt.Sprintf("%s (%s)\n", st.ONTAP.VersionFull, st.Model)
}

func (s *ontapSession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return st.ONTAP.ClusterName + "::> "
}

func (s *ontapSession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	fields := strings.Fields(trimmed)

	switch lower {
	case "exit", "quit", "logout":
		return "Goodbye.", true
	case "help", "?":
		return strings.Join([]string{
			"Available ONTAP CLI commands:",
			"  cluster show",
			"  cluster identity show",
			"  vserver show",
			"  volume show [-vserver <name>] [-volume <name>]",
			"  snapshot show [-volume <name>]",
			"  cifs share show",
			"  export-policy show",
			"  system node show",
			"  version",
			"  exit",
		}, "\n"), false
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch {
	case lower == "version":
		return st.ONTAP.VersionFull, false

	case strings.HasPrefix(lower, "cluster identity show"):
		return fmt.Sprintf(
			"Cluster UUID:     %s\nCluster Name:     %s\nCluster Location: %s\nCluster Contact:  %s",
			st.ONTAP.ClusterUUID, st.ONTAP.ClusterName, st.Location, st.SNMP.SysContact,
		), false

	case strings.HasPrefix(lower, "cluster show"):
		var b strings.Builder
		b.WriteString(fmt.Sprintf("%-20s %-10s %-12s %-10s\n", "Node", "Health", "Eligibility", "Epsilon"))
		b.WriteString(strings.Repeat("-", 56) + "\n")
		b.WriteString(fmt.Sprintf("%-20s %-10s %-12s %-10s", st.ONTAP.NodeName, "true", "true", "true"))
		return b.String(), false

	case strings.HasPrefix(lower, "system node show"):
		uptime := time.Since(s.twin.startedAt).Round(time.Second)
		return fmt.Sprintf(
			"Node:          %s\nModel:         %s\nSerial Number: %s\nHealth:        true\nUptime:        %s\nVersion:       %s",
			st.ONTAP.NodeName, st.Model, st.Serial, uptime, st.SoftwareVersion,
		), false

	case strings.HasPrefix(lower, "vserver show"):
		var b strings.Builder
		b.WriteString(fmt.Sprintf("%-16s %-10s %-10s %-10s %-18s %-14s\n",
			"Vserver", "Type", "Subtype", "State", "Root Volume", "Aggregate"))
		b.WriteString(strings.Repeat("-", 82) + "\n")
		for _, svm := range st.ONTAP.SVMs {
			aggr := "-"
			if len(svm.Aggregates) > 0 {
				aggr = svm.Aggregates[0]
			}
			b.WriteString(fmt.Sprintf("%-16s %-10s %-10s %-10s %-18s %-14s\n",
				svm.Name, "data", svm.Subtype, svm.State, svm.RootVolume, aggr))
		}
		b.WriteString(fmt.Sprintf("%d entries were displayed.", len(st.ONTAP.SVMs)))
		return b.String(), false

	case strings.HasPrefix(lower, "volume show"):
		vserverFilter := parseCLIFlag(fields, "-vserver")
		volFilter := parseCLIFlag(fields, "-volume")

		var b strings.Builder
		b.WriteString(fmt.Sprintf("%-14s %-18s %-12s %-8s %-10s %-10s %-6s\n",
			"Vserver", "Volume", "Aggregate", "State", "Size", "Available", "Used%"))
		b.WriteString(strings.Repeat("-", 84) + "\n")
		count := 0
		for _, v := range st.ONTAP.Volumes {
			if vserverFilter != "" && !strings.EqualFold(v.SVMName, vserverFilter) {
				continue
			}
			if volFilter != "" && !strings.EqualFold(v.Name, volFilter) {
				continue
			}
			avail := v.SizeBytes - v.UsedBytes
			if avail < 0 {
				avail = 0
			}
			usedPct := 0
			if v.SizeBytes > 0 {
				usedPct = int((v.UsedBytes * 100) / v.SizeBytes)
			}
			b.WriteString(fmt.Sprintf("%-14s %-18s %-12s %-8s %-10s %-10s %d%%\n",
				v.SVMName, v.Name, v.Aggregate, v.State, formatIEC(v.SizeBytes), formatIEC(avail), usedPct))
			count++
		}
		b.WriteString(fmt.Sprintf("%d entries were displayed.", count))
		return b.String(), false

	case strings.HasPrefix(lower, "snapshot show"):
		volFilter := parseCLIFlag(fields, "-volume")
		var b strings.Builder
		b.WriteString(fmt.Sprintf("%-14s %-18s %-26s %-10s %-22s\n",
			"Vserver", "Volume", "Snapshot", "Size", "Create Time"))
		b.WriteString(strings.Repeat("-", 94) + "\n")
		count := 0
		for _, v := range st.ONTAP.Volumes {
			if volFilter != "" && !strings.EqualFold(v.Name, volFilter) {
				continue
			}
			for _, sn := range v.Snapshots {
				b.WriteString(fmt.Sprintf("%-14s %-18s %-26s %-10s %-22s\n",
					v.SVMName, v.Name, sn.Name, formatIEC(sn.SizeBytes), sn.CreateTime))
				count++
			}
		}
		b.WriteString(fmt.Sprintf("%d entries were displayed.", count))
		return b.String(), false

	case strings.HasPrefix(lower, "cifs share show"):
		var b strings.Builder
		b.WriteString(fmt.Sprintf("%-14s %-16s %-18s %s\n", "Vserver", "Share", "Path", "Comment"))
		b.WriteString(strings.Repeat("-", 72) + "\n")
		for _, sh := range st.ONTAP.CIFSShares {
			b.WriteString(fmt.Sprintf("%-14s %-16s %-18s %s\n", sh.SVMName, sh.Name, sh.Path, sh.Comment))
		}
		b.WriteString(fmt.Sprintf("%d entries were displayed.", len(st.ONTAP.CIFSShares)))
		return b.String(), false

	case strings.HasPrefix(lower, "export-policy show"):
		var b strings.Builder
		b.WriteString(fmt.Sprintf("%-14s %-18s %s\n", "Vserver", "Policy Name", "Rules"))
		b.WriteString(strings.Repeat("-", 44) + "\n")
		for _, ep := range st.ONTAP.ExportPolicies {
			b.WriteString(fmt.Sprintf("%-14s %-18s %d\n", ep.SVMName, ep.Name, len(ep.Rules)))
		}
		b.WriteString(fmt.Sprintf("%d entries were displayed.", len(st.ONTAP.ExportPolicies)))
		return b.String(), false

	default:
		return fmt.Sprintf("Error: %q is not a recognized command. Type \"help\" for available commands.", trimmed), false
	}
}

type synologySession struct {
	twin *Twin
	user string
}

func (s *synologySession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return fmt.Sprintf("Synology DiskStation %s (DSM %s)\n", st.Model, st.SoftwareVersion)
}

func (s *synologySession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	return fmt.Sprintf("%s@%s:~$ ", s.user, st.Hostname)
}

func (s *synologySession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)

	switch lower {
	case "exit", "quit", "logout":
		return "logout", true
	case "help":
		return "Supported commands: uname -a, hostname, whoami, id, cat /etc.defaults/VERSION, df -h, ls, ls /volume1, synoshare --enum all, uptime, exit", false
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	switch {
	case lower == "uname -a" || lower == "uname":
		return fmt.Sprintf("Linux %s 4.4.302+ #%s SMP x86_64 GNU/Linux synology_v1000_1821+",
			st.Hostname, st.Synology.BuildNumber), false
	case lower == "hostname":
		return st.Hostname, false
	case lower == "whoami":
		return s.user, false
	case lower == "id":
		return fmt.Sprintf("uid=1024(%s) gid=100(users) groups=100(users),101(administrators)", s.user), false
	case lower == "cat /etc.defaults/version":
		return strings.Join([]string{
			`majorversion="7"`,
			`minorversion="2"`,
			`productversion="7.2.2"`,
			fmt.Sprintf(`buildnumber="%s"`, st.Synology.BuildNumber),
			fmt.Sprintf(`smallfixnumber="0"`),
			fmt.Sprintf(`model="%s"`, st.Model),
		}, "\n"), false
	case lower == "df -h" || lower == "df":
		return strings.Join([]string{
			"Filesystem      Size  Used Avail Use% Mounted on",
			"/dev/md0        2.3G  1.4G  812M  64% /",
			"/dev/vg1000/lv   14T  5.8T  8.2T  42% /volume1",
			"/dev/vg1001/lv   28T  9.1T   19T  33% /volume2",
		}, "\n"), false
	case lower == "ls" || lower == "ls /volume1" || lower == "ls -la /volume1":
		names := make([]string, 0, len(st.Synology.Shares))
		for _, sh := range st.Synology.Shares {
			names = append(names, sh.Name)
		}
		return strings.Join(names, "  "), false
	case strings.HasPrefix(lower, "synoshare"):
		var b strings.Builder
		b.WriteString(fmt.Sprintf("SYNOShare Enum (%d shares):\n", len(st.Synology.Shares)))
		for _, sh := range st.Synology.Shares {
			b.WriteString(fmt.Sprintf("  %s (%s%s) - %s\n", sh.Name, sh.Volume, sh.Path, sh.Description))
		}
		return strings.TrimRight(b.String(), "\n"), false
	case lower == "uptime":
		return fmt.Sprintf(" up %s,  1 user,  load average: 0.14, 0.18, 0.12",
			time.Since(s.twin.startedAt).Round(time.Second)), false
	default:
		return fmt.Sprintf("-ash: %s: command not found", strings.Fields(trimmed)[0]), false
	}
}

func parseCLIFlag(fields []string, flag string) string {
	for i := 0; i < len(fields)-1; i++ {
		if strings.EqualFold(fields[i], flag) {
			return fields[i+1]
		}
	}
	return ""
}

func formatIEC(bytes int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case bytes >= tib:
		return fmt.Sprintf("%.1fTB", float64(bytes)/float64(tib))
	case bytes >= gib:
		return fmt.Sprintf("%.1fGB", float64(bytes)/float64(gib))
	case bytes >= mib:
		return fmt.Sprintf("%.1fMB", float64(bytes)/float64(mib))
	case bytes >= kib:
		return fmt.Sprintf("%.1fKB", float64(bytes)/float64(kib))
	default:
		return fmt.Sprintf("%dB", bytes)
	}
}
