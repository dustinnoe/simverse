package compute

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

// HandleSSH serves SSH (:22/tcp) on hypervisor and Docker host profiles, supporting
// both interactive shell sessions and single-command exec (`esxcli`, `vim-cmd`,
// `qm`, `docker`, `uname -a`, etc.).
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.serviceEnabled("ssh") {
		if conn != nil {
			_ = conn.Close()
		}
		return fmt.Errorf("ssh is not enabled on compute device %s (profile %s)", t.id, st.Profile)
	}

	prof := st.effectiveProfile()
	opts := sshserver.ServerOptions{
		ServerVersion: prof.SSHVersion,
		RawExec:       true,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()
			user := c.User()
			if _, ok := cur.authenticateAccount(user, string(pass)); ok {
				return &ssh.Permissions{}, nil
			}
			// Allow short root username when root@pam is configured on Proxmox.
			if !strings.Contains(user, "@") {
				if _, ok := cur.authenticateAccount(user+"@pam", string(pass)); ok {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, fmt.Errorf("invalid credentials for %q", user)
		},
		OnAuthSuccess: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "info", "ssh",
				fmt.Sprintf("Compute SSH login succeeded for user %q (profile %s)", user, prof.ID),
				map[string]any{
					"user":        user,
					"method":      method,
					"profile":     prof.ID,
					"remote_addr": remoteAddr,
				})
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.emitTelemetry("auth", "warn", "ssh",
				fmt.Sprintf("Compute SSH authentication failed for user %q (profile %s)", user, prof.ID),
				map[string]any{
					"user":        user,
					"method":      method,
					"profile":     prof.ID,
					"remote_addr": remoteAddr,
				})
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, user string) sshserver.SessionHandler {
		if user == "" {
			user = "root"
		}
		return &computeSSHSession{
			twin:    t,
			user:    user,
			prompt:  prof.SSHPrompt,
			banner:  prof.SSHBanner,
			profile: prof.ID,
		}
	})
}

type computeSSHSession struct {
	twin    *Twin
	user    string
	prompt  string
	banner  string
	profile string
}

func (s *computeSSHSession) Banner() string { return s.banner }
func (s *computeSSHSession) Prompt() string { return s.prompt }

func (s *computeSSHSession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	fields := strings.Fields(trimmed)
	cmd := strings.ToLower(fields[0])

	switch cmd {
	case "exit", "quit", "logout":
		return "logout", true

	case "help":
		return s.renderHelp(), false

	case "uname":
		return s.execUname(ctx, fields[1:]), false

	case "hostname":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return st.Hostname, false

	case "whoami":
		return s.user, false

	case "id":
		if s.user == "root" {
			return "uid=0(root) gid=0(root) groups=0(root)", false
		}
		return fmt.Sprintf("uid=1000(%s) gid=1000(%s) groups=1000(%s)", s.user, s.user, s.user), false

	case "uptime":
		secs := int(time.Since(s.twin.startedAt).Seconds()) + 86400
		return fmt.Sprintf(" %s up %d days, 0:00,  1 user,  load average: 0.14, 0.12, 0.09",
			time.Now().UTC().Format("15:04:05"), secs/86400), false

	case "esxcli":
		return s.execEsxcli(ctx, fields[1:]), false

	case "vim-cmd":
		return s.execVimCmd(ctx, fields[1:]), false

	case "qm":
		return s.execQM(ctx, fields[1:]), false

	case "pveversion":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return fmt.Sprintf("pve-manager/%s/%s (running kernel: 6.8.12-2-pve)", st.ProductVersion, st.Build), false

	case "docker":
		return s.execDocker(ctx, fields[1:]), false

	default:
		return fmt.Sprintf("sh: %s: command not found", fields[0]), false
	}
}

func (s *computeSSHSession) renderHelp() string {
	return strings.Join([]string{
		"Supported compute SSH commands:",
		"  esxcli system version get              Display VMware ESXi product/version/build",
		"  vim-cmd vmsvc/getallvms                List ESXi/vCenter virtual machines",
		"  vim-cmd vmsvc/power.getstate <vmid>    Show VM power state",
		"  vim-cmd vmsvc/power.on|off <vmid>      Power on or off an ESXi VM",
		"  qm list                                List Proxmox VE QEMU virtual machines",
		"  qm start|stop|reboot|status <vmid>     Manage a Proxmox QEMU VM",
		"  pveversion                             Show Proxmox VE manager version",
		"  docker ps [-a]                         List Docker containers",
		"  docker images                          List local Docker images",
		"  docker start|stop <id|name>            Start or stop a Docker container",
		"  docker version                         Display Docker Engine version",
		"  uname -a                               Display kernel and platform information",
		"  hostname | whoami | id | uptime | exit",
	}, "\n")
}

func (s *computeSSHSession) execUname(ctx context.Context, args []string) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if len(args) == 0 {
		if st.effectiveProfile().ID == "vmware_vcenter" {
			return "VMkernel"
		}
		return "Linux"
	}

	switch st.effectiveProfile().ID {
	case "vmware_vcenter":
		return fmt.Sprintf("VMkernel %s %s #1 SMP Release build-%s x86_64 VMware ESXi",
			st.Hostname, st.ProductVersion, st.Build)
	case "proxmox_ve":
		return fmt.Sprintf("Linux %s 6.8.12-2-pve #1 SMP PREEMPT_DYNAMIC PMX 6.8.12-2 x86_64 GNU/Linux", st.Hostname)
	default:
		return fmt.Sprintf("Linux %s 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux", st.Hostname)
	}
}

func (s *computeSSHSession) execEsxcli(ctx context.Context, args []string) string {
	joined := strings.ToLower(strings.Join(args, " "))
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if joined == "system version get" {
		parts := strings.Split(st.ProductVersion, ".")
		update := "0"
		if len(parts) >= 3 {
			update = parts[2]
		}
		return strings.Join([]string{
			"   Product: VMware ESXi",
			fmt.Sprintf("   Version: %s", st.ProductVersion),
			fmt.Sprintf("   Build: Releasebuild-%s", st.Build),
			fmt.Sprintf("   Update: %s", update),
			"   Patch: 0",
		}, "\n")
	}
	if joined == "system hostname get" {
		return strings.Join([]string{
			fmt.Sprintf("   Domain Name: net.simverse"),
			fmt.Sprintf("   Fully Qualified Domain Name: %s", s.twin.hostname),
			fmt.Sprintf("   Host Name: %s", st.Hostname),
		}, "\n")
	}
	return fmt.Sprintf("Error: Unknown esxcli command %q (try: esxcli system version get)", strings.Join(args, " "))
}

func (s *computeSSHSession) execVimCmd(ctx context.Context, args []string) string {
	if len(args) == 0 {
		return "Usage: vim-cmd vmsvc/<getallvms|power.getstate|power.on|power.off> [vmid]"
	}
	sub := strings.ToLower(args[0])

	switch sub {
	case "vmsvc/getallvms":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		var b strings.Builder
		b.WriteString("Vmid   Name            File                                        Guest OS          Version   Annotation\n")
		for _, vm := range st.VSphereVMs {
			ds := "vsanDatastore"
			for _, d := range st.VSphereDatastores {
				if d.Datastore == vm.Datastore {
					ds = d.Name
					break
				}
			}
			vmxPath := fmt.Sprintf("[%s] %s/%s.vmx", ds, vm.Name, vm.Name)
			hwVer := strings.ToLower(strings.ReplaceAll(vm.HardwareVersion, "_", "-"))
			if hwVer == "" {
				hwVer = "vmx-21"
			}
			fmt.Fprintf(&b, "%-6d %-15s %-43s %-17s %-9s %s\n",
				vm.Vmid, vm.Name, vmxPath, vm.GuestOS, hwVer, vm.PowerState)
		}
		return strings.TrimRight(b.String(), "\n")

	case "vmsvc/power.getstate":
		if len(args) < 2 {
			return "Usage: vim-cmd vmsvc/power.getstate <vmid>"
		}
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		for _, vm := range st.VSphereVMs {
			if fmt.Sprintf("%d", vm.Vmid) == args[1] || vm.VM == args[1] {
				stateStr := "Powered off"
				switch vm.PowerState {
				case "POWERED_ON":
					stateStr = "Powered on"
				case "SUSPENDED":
					stateStr = "Suspended"
				}
				return fmt.Sprintf("Retrieved runtime info\n%s", stateStr)
			}
		}
		return fmt.Sprintf("Unable to find a VM corresponding to %q", args[1])

	case "vmsvc/power.on":
		if len(args) < 2 {
			return "Usage: vim-cmd vmsvc/power.on <vmid>"
		}
		vm, err := s.twin.applyVSphereVMPower(ctx, args[1], "start", "ssh", s.user)
		if err != nil {
			return "Error: " + err.Error()
		}
		return fmt.Sprintf("Powering on VM %s (%d): %s", vm.Name, vm.Vmid, vm.PowerState)

	case "vmsvc/power.off":
		if len(args) < 2 {
			return "Usage: vim-cmd vmsvc/power.off <vmid>"
		}
		vm, err := s.twin.applyVSphereVMPower(ctx, args[1], "stop", "ssh", s.user)
		if err != nil {
			return "Error: " + err.Error()
		}
		return fmt.Sprintf("Powering off VM %s (%d): %s", vm.Name, vm.Vmid, vm.PowerState)

	default:
		return fmt.Sprintf("Error: Unsupported vim-cmd subcommand %q", args[0])
	}
}

func (s *computeSSHSession) execQM(ctx context.Context, args []string) string {
	if len(args) == 0 {
		return "Usage: qm <list|status|start|stop|reboot> [vmid]"
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "list":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		var b strings.Builder
		b.WriteString("      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID       \n")
		for _, vm := range st.ProxmoxVMs {
			memMB := vm.MaxMem / (1024 * 1024)
			diskGB := float64(vm.MaxDisk) / (1024 * 1024 * 1024)
			fmt.Fprintf(&b, "%10d %-20s %-10s %-10d %12.2f %-10d\n",
				vm.VMID, vm.Name, vm.Status, memMB, diskGB, vm.PID)
		}
		return strings.TrimRight(b.String(), "\n")

	case "status":
		if len(args) < 2 {
			return "Usage: qm status <vmid>"
		}
		vmid, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Sprintf("invalid vmid %q", args[1])
		}
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		for _, vm := range st.ProxmoxVMs {
			if vm.VMID == vmid {
				return fmt.Sprintf("status: %s", vm.Status)
			}
		}
		return fmt.Sprintf("Configuration file 'nodes/%s/qemu-server/%d.conf' does not exist", st.Hostname, vmid)

	case "start", "stop", "reboot":
		if len(args) < 2 {
			return fmt.Sprintf("Usage: qm %s <vmid>", sub)
		}
		vmid, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Sprintf("invalid vmid %q", args[1])
		}
		_, vm, err := s.twin.applyProxmoxVMPower(ctx, "", vmid, sub, "ssh", s.user)
		if err != nil {
			return "Error: " + err.Error()
		}
		return fmt.Sprintf("VM %d (%s) status: %s", vm.VMID, vm.Name, vm.Status)

	default:
		return fmt.Sprintf("Error: Unsupported qm subcommand %q", args[0])
	}
}

func (s *computeSSHSession) execDocker(ctx context.Context, args []string) string {
	if len(args) == 0 {
		return "Usage: docker <ps|images|version|start|stop> [args]"
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "ps":
		showAll := false
		for _, a := range args[1:] {
			if a == "-a" || a == "--all" {
				showAll = true
			}
		}
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		var b strings.Builder
		b.WriteString("CONTAINER ID   IMAGE                  COMMAND                    STATUS              PORTS                    NAMES\n")
		for _, c := range st.DockerContainers {
			if !showAll && c.State != "running" {
				continue
			}
			shortID := c.ID
			if len(shortID) > 12 {
				shortID = shortID[:12]
			}
			portStr := formatDockerPorts(c.Ports)
			cmdStr := fmt.Sprintf("%q", c.Command)
			if len(cmdStr) > 24 {
				cmdStr = cmdStr[:21] + "...\""
			}
			fmt.Fprintf(&b, "%-14s %-22s %-26s %-19s %-24s %s\n",
				shortID, c.Image, cmdStr, c.Status, portStr, c.Name)
		}
		return strings.TrimRight(b.String(), "\n")

	case "images":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()

		var b strings.Builder
		b.WriteString("REPOSITORY             TAG           IMAGE ID       SIZE\n")
		for _, img := range st.DockerImages {
			repo, tag := "<none>", "<none>"
			if len(img.RepoTags) > 0 {
				parts := strings.SplitN(img.RepoTags[0], ":", 2)
				repo = parts[0]
				if len(parts) == 2 {
					tag = parts[1]
				} else {
					tag = "latest"
				}
			}
			shortID := strings.TrimPrefix(img.ID, "sha256:")
			if len(shortID) > 12 {
				shortID = shortID[:12]
			}
			sizeMB := fmt.Sprintf("%.1fMB", float64(img.Size)/(1000*1000))
			fmt.Fprintf(&b, "%-22s %-13s %-14s %s\n", repo, tag, shortID, sizeMB)
		}
		return strings.TrimRight(b.String(), "\n")

	case "version":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return strings.Join([]string{
			"Client: Docker Engine - Community",
			fmt.Sprintf(" Version:           %s", st.ProductVersion),
			fmt.Sprintf(" API version:       %s", dockerAPIVersion),
			"Server: Docker Engine - Community",
			fmt.Sprintf(" Engine Version:    %s", st.ProductVersion),
			fmt.Sprintf(" API version:       %s", dockerAPIVersion),
			" OS/Arch:           linux/amd64",
		}, "\n")

	case "start", "stop":
		if len(args) < 2 {
			return fmt.Sprintf("Usage: docker %s <container>", sub)
		}
		ctr, err := s.twin.applyDockerContainerAction(ctx, args[1], sub, "ssh")
		if err != nil {
			return "Error response from daemon: " + err.Error()
		}
		return ctr.Name

	default:
		return fmt.Sprintf("docker: '%s' is not a docker command.", args[0])
	}
}

func formatDockerPorts(ports []DockerPort) string {
	if len(ports) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		if p.PublicPort > 0 {
			ip := p.IP
			if ip == "" {
				ip = "0.0.0.0"
			}
			parts = append(parts, fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, p.Type))
		} else {
			parts = append(parts, fmt.Sprintf("%d/%s", p.PrivatePort, p.Type))
		}
	}
	return strings.Join(parts, ", ")
}
