package sshutil

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

var (
	hostSignerOnce sync.Once
	hostSigner     ssh.Signer
	hostSignerErr  error
)

// DefaultHostSigner returns a process-wide Ed25519 SSH host key signer.
func DefaultHostSigner() (ssh.Signer, error) {
	hostSignerOnce.Do(func() {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			hostSignerErr = fmt.Errorf("generate ssh host key: %w", err)
			return
		}
		hostSigner, hostSignerErr = ssh.NewSignerFromKey(priv)
	})
	return hostSigner, hostSignerErr
}

// SessionHandler handles interactive and single-command SSH sessions for a mock network device.
type SessionHandler interface {
	Banner() string
	Prompt() string
	Exec(ctx context.Context, line string) (output string, exit bool)
}

// ServeConn completes the SSH handshake and serves exec and interactive shell channels.
func ServeConn(ctx context.Context, conn net.Conn, expectedUser, expectedPass string, newSession func() SessionHandler) error {
	signer, err := DefaultHostSigner()
	if err != nil {
		return err
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if expectedUser != "" && c.User() != expectedUser {
				return nil, fmt.Errorf("invalid username %q", c.User())
			}
			if expectedPass != "" && string(pass) != expectedPass {
				return nil, fmt.Errorf("invalid password")
			}
			return &ssh.Permissions{}, nil
		},
		NoClientAuth: expectedUser == "" && expectedPass == "",
	}
	cfg.AddHostKey(signer)

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return err
	}
	defer sshConn.Close()

	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go handleSessionChannel(ctx, ch, requests, newSession())
	}
	return nil
}

func handleSessionChannel(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request, sess SessionHandler) {
	defer ch.Close()

	for req := range requests {
		switch req.Type {
		case "pty-req", "window-change", "env":
			_ = req.Reply(true, nil)
		case "exec":
			cmd := parseExecPayload(req.Payload)
			_ = req.Reply(true, nil)
			for _, line := range splitCommands(cmd) {
				out, exit := sess.Exec(ctx, line)
				if out != "" {
					if !strings.HasSuffix(out, "\n") {
						out += "\n"
					}
					_, _ = io.WriteString(ch, out)
				}
				if exit {
					break
				}
			}
			sendExitStatus(ch, 0)
			return
		case "shell":
			_ = req.Reply(true, nil)
			runInteractiveShell(ctx, ch, sess)
			sendExitStatus(ch, 0)
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func runInteractiveShell(ctx context.Context, ch ssh.Channel, sess SessionHandler) {
	if banner := sess.Banner(); banner != "" {
		_, _ = io.WriteString(ch, banner+"\n")
	}
	_, _ = io.WriteString(ch, sess.Prompt())

	scanner := bufio.NewScanner(ch)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		out, exit := sess.Exec(ctx, line)
		if out != "" {
			if !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			_, _ = io.WriteString(ch, out)
		}
		if exit {
			return
		}
		_, _ = io.WriteString(ch, sess.Prompt())
	}
}

func parseExecPayload(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload[:4])
	if int(n) > len(payload)-4 {
		n = uint32(len(payload) - 4)
	}
	return string(payload[4 : 4+n])
}

func splitCommands(cmd string) []string {
	raw := strings.Split(cmd, ";")
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		for _, sub := range strings.Split(part, "\n") {
			s := strings.TrimSpace(sub)
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func sendExitStatus(ch ssh.Channel, status uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], status)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}
