package windows

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
	"golang.org/x/crypto/ssh"
)

// HandleSSH serves OpenSSH for Windows connections when ssh.installed && ssh.running.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.SSH.Installed || !st.SSH.Running {
		return conn.Close()
	}

	banner := st.SSH.Banner
	if banner == "" {
		banner = "SSH-2.0-OpenSSH_for_Windows_8.1"
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") {
		banner = "SSH-2.0-" + banner
	}

	opts := sshserver.ServerOptions{
		ServerVersion: banner,
		HostSigner:    t.hostSigner,
		RawExec:       true,
		LineEnding:    "\r\n",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()
			if !cur.SSH.AllowPasswords {
				return nil, fmt.Errorf("password authentication disabled")
			}
			u, ok := cur.FindUser(c.User())
			if !ok || !u.Enabled || u.Password != string(pass) {
				return nil, fmt.Errorf("invalid credentials for %q", c.User())
			}
			return &ssh.Permissions{Extensions: map[string]string{"user": u.Username}}, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()
			u, ok := cur.FindUser(c.User())
			if !ok || !u.Enabled {
				return nil, fmt.Errorf("unknown user %q", c.User())
			}
			want := key.Marshal()
			for _, raw := range u.AuthorizedKeys {
				parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
				if err == nil && bytes.Equal(parsed.Marshal(), want) {
					return &ssh.Permissions{Extensions: map[string]string{"user": u.Username}}, nil
				}
			}
			return nil, fmt.Errorf("unauthorized public key")
		},
		OnAuthSuccess: func(user, method, remoteAddr string) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			cur.AppendEvent("Security", 4624, "Microsoft-Windows-Security-Auditing",
				fmt.Sprintf("An account was successfully logged on via OpenSSH (%s): Account=%s Source=%s", method, user, remoteAddr))
			_ = t.saveStateLocked(ctx, cur)
			t.mu.Unlock()
			t.recordActivity(ctx, "ssh", "AUTH", "/ssh/auth", remoteAddr, 200, fmt.Sprintf("user=%s method=%s", user, method))
		},
		OnAuthFailure: func(user, method, remoteAddr string) {
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			cur.AppendEvent("Security", 4625, "Microsoft-Windows-Security-Auditing",
				fmt.Sprintf("An account failed to log on via OpenSSH (%s): Account=%s Source=%s", method, user, remoteAddr))
			_ = t.saveStateLocked(ctx, cur)
			t.mu.Unlock()
			t.recordActivity(ctx, "ssh", "AUTH_FAIL", "/ssh/auth", remoteAddr, 401, fmt.Sprintf("user=%s method=%s", user, method))
		},
	}

	return sshserver.ServeConnWithOptions(ctx, conn, opts, func(perms *ssh.Permissions, user string) sshserver.SessionHandler {
		u := user
		if perms != nil && perms.Extensions["user"] != "" {
			u = perms.Extensions["user"]
		}
		if u == "" {
			u = "Administrator"
		}
		var remoteAddr string
		if addr := conn.RemoteAddr(); addr != nil {
			remoteAddr = addr.String()
		}
		return &winSSHSession{
			twin:         t,
			user:         u,
			cwd:          `C:\Users\` + u,
			defaultShell: st.SSH.DefaultShell,
			remoteAddr:   remoteAddr,
		}
	})
}

type winSSHSession struct {
	twin         *Twin
	user         string
	cwd          string
	defaultShell string
	remoteAddr   string
}

func (s *winSSHSession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	if strings.EqualFold(s.defaultShell, "powershell") {
		return fmt.Sprintf("Windows PowerShell\r\nCopyright (C) Microsoft Corporation. All rights reserved.\r\n")
	}
	return fmt.Sprintf("Microsoft Windows [Version %s]\r\n(c) Microsoft Corporation. All rights reserved.\r\n", st.OS.FullVersionString())
}

func (s *winSSHSession) Prompt() string {
	if strings.EqualFold(s.defaultShell, "powershell") {
		return fmt.Sprintf("PS %s> ", s.cwd)
	}
	return fmt.Sprintf("%s>", s.cwd)
}

func (s *winSSHSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.ExecDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" {
			return stdout + "\r\n" + stderr, exit
		}
		return stderr, exit
	}
	return stdout, exit
}

func (s *winSSHSession) ExecDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	s.twin.recordActivity(ctx, "ssh", "EXEC", "/ssh/exec", s.remoteAddr, 200, fmt.Sprintf("user=%s cmd=%s", s.user, line))
	res := s.twin.ExecuteCommand(ctx, s.user, s.cwd, line)
	s.cwd = res.NewCWD
	return res.Stdout, res.Stderr, res.ExitCode, res.ExitSession
}
