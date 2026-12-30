package storage

import (
	"bufio"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"time"
)

func (t *Twin) handleFTPConn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return nil
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.serviceEnabled("ftp") {
		return fmt.Errorf("ftp is not enabled on storage device %s", t.id)
	}

	banner := strings.TrimSpace(st.FTP.Banner)
	if banner == "" {
		switch st.Profile {
		case "synology_nas":
			banner = fmt.Sprintf("%s FTP server (Synology DiskStation) ready.", st.Hostname)
		case "netapp_ontap":
			banner = fmt.Sprintf("%s FTP server (NetApp ONTAP) ready.", st.Hostname)
		default:
			banner = fmt.Sprintf("%s FTP server ready.", st.Hostname)
		}
	}
	if _, err := io.WriteString(conn, "220 "+banner+"\r\n"); err != nil {
		return err
	}

	remoteAddr := ""
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}

	reader := bufio.NewReader(conn)
	var pendingUser string
	var authedUser string
	authenticated := false
	cwd := "/"
	transferType := "A"

	writeLine := func(s string) error {
		_, err := io.WriteString(conn, s+"\r\n")
		return err
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF || ctx.Err() != nil {
				return nil
			}
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}

		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(strings.TrimSpace(cmd))
		arg = strings.TrimSpace(arg)

		switch cmd {
		case "USER":
			if arg == "" {
				if err := writeLine("501 Syntax error in parameters or arguments."); err != nil {
					return err
				}
				continue
			}
			pendingUser = arg
			authenticated = false
			if err := writeLine(fmt.Sprintf("331 Password required for %s.", pendingUser)); err != nil {
				return err
			}

		case "PASS":
			if pendingUser == "" {
				if err := writeLine("503 Login with USER first."); err != nil {
					return err
				}
				continue
			}
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()

			anonOK := cur.FTP.AllowAnonymous && (strings.EqualFold(pendingUser, "anonymous") || strings.EqualFold(pendingUser, "ftp"))
			credOK := subtle.ConstantTimeCompare([]byte(pendingUser), []byte(cur.Username)) == 1 &&
				subtle.ConstantTimeCompare([]byte(arg), []byte(cur.Password)) == 1
			if anonOK || credOK || !cur.isAuthRequired() {
				authenticated = true
				authedUser = pendingUser
				cwd = "/"
				t.emitEvent("auth", "info", "ftp", fmt.Sprintf("FTP login succeeded for %s", authedUser), map[string]any{
					"username":    authedUser,
					"remote_addr": remoteAddr,
				})
				if err := writeLine(fmt.Sprintf("230 User %s logged in.", authedUser)); err != nil {
					return err
				}
			} else {
				failedUser := pendingUser
				pendingUser = ""
				authenticated = false
				t.emitEvent("auth", "warn", "ftp", fmt.Sprintf("FTP login failed for %s", failedUser), map[string]any{
					"username":    failedUser,
					"remote_addr": remoteAddr,
				})
				if err := writeLine("530 Login incorrect."); err != nil {
					return err
				}
			}

		case "SYST":
			if err := writeLine("215 UNIX Type: L8"); err != nil {
				return err
			}

		case "FEAT":
			resp := "211-Extensions supported:\r\n" +
				" UTF8\r\n" +
				" SIZE\r\n" +
				" MDTM\r\n" +
				" TVFS\r\n" +
				" REST STREAM\r\n" +
				"211 End"
			if err := writeLine(resp); err != nil {
				return err
			}

		case "OPTS":
			if strings.EqualFold(arg, "UTF8 ON") {
				if err := writeLine("200 UTF8 set to on."); err != nil {
					return err
				}
			} else {
				if err := writeLine("501 Option not understood."); err != nil {
					return err
				}
			}

		case "NOOP":
			if err := writeLine("200 NOOP command successful."); err != nil {
				return err
			}

		case "STAT":
			status := fmt.Sprintf("211-FTP server status:\r\n Connected to %s\r\n Logged in as %s\r\n TYPE: %s\r\n211 End of status",
				st.Hostname, authedUser, transferType)
			if err := writeLine(status); err != nil {
				return err
			}

		case "PWD", "XPWD":
			if !authenticated {
				if err := writeLine("530 Please login with USER and PASS."); err != nil {
					return err
				}
				continue
			}
			if err := writeLine(fmt.Sprintf("257 %q is current directory.", cwd)); err != nil {
				return err
			}

		case "CWD":
			if !authenticated {
				if err := writeLine("530 Please login with USER and PASS."); err != nil {
					return err
				}
				continue
			}
			if arg == "" {
				if err := writeLine("501 Missing directory argument."); err != nil {
					return err
				}
				continue
			}
			var target string
			if strings.HasPrefix(arg, "/") {
				target = path.Clean(arg)
			} else {
				target = path.Clean(path.Join(cwd, arg))
			}
			if !strings.HasPrefix(target, "/") {
				target = "/" + target
			}
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			t.mu.Unlock()

			if ftpDirExists(cur, target) {
				cwd = target
				if err := writeLine("250 CWD command successful."); err != nil {
					return err
				}
			} else {
				if err := writeLine(fmt.Sprintf("550 %s: No such file or directory.", arg)); err != nil {
					return err
				}
			}

		case "CDUP":
			if !authenticated {
				if err := writeLine("530 Please login with USER and PASS."); err != nil {
					return err
				}
				continue
			}
			cwd = path.Dir(cwd)
			if cwd == "." || cwd == "" {
				cwd = "/"
			}
			if err := writeLine("250 CDUP command successful."); err != nil {
				return err
			}

		case "TYPE":
			if !authenticated {
				if err := writeLine("530 Please login with USER and PASS."); err != nil {
					return err
				}
				continue
			}
			mode := strings.ToUpper(arg)
			switch {
			case mode == "I" || strings.HasPrefix(mode, "I "):
				transferType = "I"
				if err := writeLine("200 Type set to I."); err != nil {
					return err
				}
			case mode == "A" || strings.HasPrefix(mode, "A "):
				transferType = "A"
				if err := writeLine("200 Type set to A."); err != nil {
					return err
				}
			default:
				if err := writeLine("504 Command not implemented for that parameter."); err != nil {
					return err
				}
			}

		case "QUIT":
			_ = writeLine("221 Goodbye.")
			return nil

		default:
			if err := writeLine(fmt.Sprintf("500 '%s' command not understood.", cmd)); err != nil {
				return err
			}
		}
	}
}

func ftpDirExists(st DeviceState, dir string) bool {
	dir = path.Clean(dir)
	if dir == "/" {
		return true
	}
	for _, sh := range st.Synology.Shares {
		if strings.EqualFold(path.Clean(sh.Path), dir) || strings.EqualFold("/"+sh.Name, dir) {
			return true
		}
		for _, f := range sh.Files {
			if f.IsDir && strings.EqualFold(path.Clean(f.Path), dir) {
				return true
			}
		}
	}
	for _, vol := range st.ONTAP.Volumes {
		if vol.NASPath != "" && strings.EqualFold(path.Clean(vol.NASPath), dir) {
			return true
		}
		if strings.EqualFold("/"+vol.Name, dir) || strings.EqualFold("/vol/"+vol.Name, dir) {
			return true
		}
	}
	return false
}
