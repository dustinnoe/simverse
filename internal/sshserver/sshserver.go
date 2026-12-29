package sshserver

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
	"sync/atomic"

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

// DetailedSessionHandler is an optional extension to SessionHandler that supports
// separate stdout/stderr streams and explicit exit status codes (used by Windows OpenSSH).
type DetailedSessionHandler interface {
	SessionHandler
	ExecDetailed(ctx context.Context, line string) (stdout string, stderr string, exitCode uint32, exit bool)
}

// SingleKeyPromptHandler is an optional extension to SessionHandler for appliances
// whose post-login prompt accepts a single keystroke without Enter.
type SingleKeyPromptHandler interface {
	SessionHandler
	AwaitSingleKey() bool
}

// ServerOptions customizes SSH server handshake, authentication, and channel handling.
type ServerOptions struct {
	ServerVersion     string // e.g., "SSH-2.0-OpenSSH_for_Windows_8.1"
	BannerCallback    func(c ssh.ConnMetadata) string
	HostSigner        ssh.Signer
	HostSigners       []ssh.Signer
	PasswordCallback            func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error)
	KeyboardInteractiveCallback func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error)
	PublicKeyCallback           func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error)
	NoClientAuth      bool
	RawExec           bool // When true, pass the entire exec payload verbatim without splitting on ';'
	LineEnding        string
	OnAuthSuccess     func(user, method string, remoteAddr string)
	OnAuthFailure     func(user, method string, remoteAddr string)
}

// ServeConn completes the SSH handshake and serves exec and interactive shell channels.
func ServeConn(ctx context.Context, conn net.Conn, expectedUser, expectedPass string, newSession func() SessionHandler) error {
	opts := ServerOptions{
		NoClientAuth: expectedUser == "" && expectedPass == "",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if expectedUser != "" && c.User() != expectedUser {
				return nil, fmt.Errorf("invalid username %q", c.User())
			}
			if expectedPass != "" && string(pass) != expectedPass {
				return nil, fmt.Errorf("invalid password")
			}
			return &ssh.Permissions{}, nil
		},
	}
	return ServeConnWithOptions(ctx, conn, opts, func(_ *ssh.Permissions, _ string) SessionHandler {
		return newSession()
	})
}

// ServeConnWithOptions completes the SSH handshake with custom banners, auth callbacks, and raw exec support.
func ServeConnWithOptions(ctx context.Context, conn net.Conn, opts ServerOptions, newSession func(perms *ssh.Permissions, user string) SessionHandler) error {
	signers := make([]ssh.Signer, 0, len(opts.HostSigners)+1)
	if len(opts.HostSigners) > 0 {
		for _, s := range opts.HostSigners {
			if s != nil {
				signers = append(signers, s)
			}
		}
	}
	if len(signers) == 0 {
		signer := opts.HostSigner
		if signer == nil {
			var err error
			signer, err = DefaultHostSigner()
			if err != nil {
				return err
			}
		}
		signers = append(signers, signer)
	}

	cfg := &ssh.ServerConfig{
		ServerVersion:  opts.ServerVersion,
		BannerCallback: opts.BannerCallback,
		NoClientAuth:   opts.NoClientAuth,
	}
	if opts.PasswordCallback != nil {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			perms, err := opts.PasswordCallback(c, pass)
			if err != nil {
				if opts.OnAuthFailure != nil {
					opts.OnAuthFailure(c.User(), "password", c.RemoteAddr().String())
				}
				return nil, err
			}
			if opts.OnAuthSuccess != nil {
				opts.OnAuthSuccess(c.User(), "password", c.RemoteAddr().String())
			}
			return perms, nil
		}
	}
	if opts.KeyboardInteractiveCallback != nil {
		cfg.KeyboardInteractiveCallback = func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			perms, err := opts.KeyboardInteractiveCallback(c, client)
			if err != nil {
				if opts.OnAuthFailure != nil {
					opts.OnAuthFailure(c.User(), "keyboard-interactive", c.RemoteAddr().String())
				}
				return nil, err
			}
			if opts.OnAuthSuccess != nil {
				opts.OnAuthSuccess(c.User(), "keyboard-interactive", c.RemoteAddr().String())
			}
			return perms, nil
		}
	}
	if opts.PublicKeyCallback != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			perms, err := opts.PublicKeyCallback(c, key)
			if err != nil {
				if opts.OnAuthFailure != nil {
					opts.OnAuthFailure(c.User(), "publickey", c.RemoteAddr().String())
				}
				return nil, err
			}
			if opts.OnAuthSuccess != nil {
				opts.OnAuthSuccess(c.User(), "publickey", c.RemoteAddr().String())
			}
			return perms, nil
		}
	}
	for _, s := range signers {
		cfg.AddHostKey(s)
	}

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return err
	}
	defer sshConn.Close()

	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = sshConn.Close()
		case <-connDone:
		}
	}()

	go ssh.DiscardRequests(reqs)

	lineEnd := opts.LineEnding
	if lineEnd == "" {
		lineEnd = "\n"
	}

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		sess := newSession(sshConn.Permissions, sshConn.User())
		go handleSessionChannel(ctx, ch, requests, sess, opts.RawExec, lineEnd)
	}
	return nil
}

func handleSessionChannel(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request, sess SessionHandler, rawExec bool, lineEnd string) {
	defer ch.Close()

	hasPTY := false
	ptyNoEcho := false
	var termCols atomic.Int32
	termCols.Store(80)

	for req := range requests {
		switch req.Type {
		case "pty-req":
			hasPTY = true
			termCols.Store(int32(parsePTYWidth(req.Payload)))
			ptyNoEcho = !parsePTYEcho(req.Payload)
			_ = req.Reply(true, nil)
		case "window-change":
			if cols := parseWindowChangeWidth(req.Payload); cols > 0 {
				termCols.Store(int32(cols))
			}
			_ = req.Reply(true, nil)
		case "env":
			_ = req.Reply(true, nil)
		case "exec":
			cmd := parseExecPayload(req.Payload)
			_ = req.Reply(true, nil)
			go drainSessionRequests(requests, &termCols)
			var exitCode uint32
			if rawExec {
				exitCode = runSingleCommand(ctx, ch, sess, strings.TrimSpace(cmd), lineEnd, hasPTY)
			} else {
				for _, line := range splitCommands(cmd) {
					code, exit := runSingleCommandWithExit(ctx, ch, sess, line, lineEnd, hasPTY)
					exitCode = code
					if exit {
						break
					}
				}
			}
			sendExitStatus(ch, exitCode)
			return
		case "shell":
			_ = req.Reply(true, nil)
			go drainSessionRequests(requests, &termCols)
			runInteractiveShell(ctx, ch, sess, lineEnd, hasPTY, ptyNoEcho, &termCols)
			sendExitStatus(ch, 0)
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func drainSessionRequests(requests <-chan *ssh.Request, termCols *atomic.Int32) {
	for req := range requests {
		switch req.Type {
		case "window-change":
			if termCols != nil {
				if cols := parseWindowChangeWidth(req.Payload); cols > 0 {
					termCols.Store(int32(cols))
				}
			}
			_ = req.Reply(true, nil)
		case "pty-req":
			if termCols != nil {
				termCols.Store(int32(parsePTYWidth(req.Payload)))
			}
			_ = req.Reply(true, nil)
		case "env":
			_ = req.Reply(true, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func runSingleCommand(ctx context.Context, ch ssh.Channel, sess SessionHandler, line, lineEnd string, hasPTY bool) uint32 {
	code, _ := runSingleCommandWithExit(ctx, ch, sess, line, lineEnd, hasPTY)
	return code
}

func runSingleCommandWithExit(ctx context.Context, ch ssh.Channel, sess SessionHandler, line, lineEnd string, hasPTY bool) (uint32, bool) {
	outLineEnd := lineEnd
	if hasPTY {
		outLineEnd = "\r\n"
	}
	writeStream := func(w io.Writer, text string) {
		if text == "" {
			return
		}
		if hasPTY {
			text = normalizeCRLF(text)
		}
		if !strings.HasSuffix(text, "\n") && !strings.HasSuffix(text, "\x1b[H") {
			text += outLineEnd
		}
		_, _ = io.WriteString(w, text)
	}

	if detailed, ok := sess.(DetailedSessionHandler); ok {
		stdout, stderr, code, exit := detailed.ExecDetailed(ctx, line)
		writeStream(ch, stdout)
		if hasPTY {
			writeStream(ch, stderr)
		} else {
			writeStream(ch.Stderr(), stderr)
		}
		return code, exit
	}
	out, exit := sess.Exec(ctx, line)
	writeStream(ch, out)
	return 0, exit
}

func runInteractiveShell(ctx context.Context, ch ssh.Channel, sess SessionHandler, lineEnd string, hasPTY, ptyNoEcho bool, termCols *atomic.Int32) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = ch.Close()
		case <-done:
		}
	}()

	if banner := sess.Banner(); banner != "" {
		if hasPTY {
			_, _ = io.WriteString(ch, normalizeCRLF(banner)+"\r\n")
		} else {
			_, _ = io.WriteString(ch, banner+lineEnd)
		}
	}
	prompt := sess.Prompt()
	_, _ = io.WriteString(ch, prompt)

	if !hasPTY {
		scanner := bufio.NewScanner(ch)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				_, exit := runSingleCommandWithExit(ctx, ch, sess, line, lineEnd, false)
				if exit {
					return
				}
			}
			_, _ = io.WriteString(ch, sess.Prompt())
		}
		return
	}

	reader := &ptyLineReader{
		r:        bufio.NewReader(ch),
		w:        ch,
		sess:     sess,
		termCols: termCols,
		noEcho:   ptyNoEcho,
	}
	singleKey, hasSingleKey := sess.(SingleKeyPromptHandler)
	for {
		if hasSingleKey && singleKey.AwaitSingleKey() {
			b, err := reader.r.ReadByte()
			if err != nil {
				return
			}
			if !ptyNoEcho {
				_, _ = io.WriteString(ch, string(b)+"\r\n")
			}
			_, exit := runSingleCommandWithExit(ctx, ch, sess, string(b), "\r\n", true)
			if exit {
				return
			}
			prompt = sess.Prompt()
			_, _ = io.WriteString(ch, prompt)
			continue
		}
		line, canceled, err := reader.ReadLine(ctx, prompt)
		if err != nil {
			return
		}
		if !canceled {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				_, exit := runSingleCommandWithExit(ctx, ch, sess, trimmed, "\r\n", true)
				if exit {
					return
				}
			}
		}
		prompt = sess.Prompt()
		_, _ = io.WriteString(ch, prompt)
	}
}

type ptyLineReader struct {
	r          *bufio.Reader
	w          io.Writer
	skipNextLF bool
	history    []string
	sess       SessionHandler
	termCols   *atomic.Int32
	noEcho     bool
}

type cycleSession struct {
	replaceStart int
	replaceEnd   int
	candidates   []CompletionCandidate
	index        int
}

func (p *ptyLineReader) cols() int {
	if p.termCols != nil {
		if c := int(p.termCols.Load()); c > 0 {
			return c
		}
	}
	return 80
}

func (p *ptyLineReader) pushHistory(line string) {
	if strings.TrimSpace(line) == "" {
		return
	}
	if len(p.history) > 0 && p.history[len(p.history)-1] == line {
		return
	}
	p.history = append(p.history, line)
	if len(p.history) > 100 {
		p.history = p.history[len(p.history)-100:]
	}
}

func (p *ptyLineReader) ReadLine(ctx context.Context, prompt string) (string, bool, error) {
	buf := make([]rune, 0, 64)
	cursor := 0
	histIdx := len(p.history)
	draft := ""
	lastWasTab := false
	var cycle *cycleSession

	interactive, _ := p.sess.(InteractiveSessionHandler)
	helper, _ := p.sess.(HelpSessionHandler)
	ctrlHandler, _ := p.sess.(ControlKeyHandler)

	currentProfile := func() InteractiveProfile {
		if interactive == nil {
			return InteractiveProfile{}
		}
		return interactive.InteractiveProfile()
	}

	resetCompletionState := func() {
		lastWasTab = false
		cycle = nil
	}

	replaceLine := func(newText string) {
		oldLen := len(buf)
		if cursor > 0 {
			_, _ = io.WriteString(p.w, strings.Repeat("\b", cursor))
		}
		newRunes := []rune(newText)
		_, _ = io.WriteString(p.w, newText)
		if diff := oldLen - len(newRunes); diff > 0 {
			_, _ = io.WriteString(p.w, strings.Repeat(" ", diff)+strings.Repeat("\b", diff))
		}
		buf = newRunes
		cursor = len(buf)
	}

	spliceBuf := func(start, end int, replacement string) ([]rune, int) {
		if start < 0 {
			start = 0
		}
		if end > len(buf) {
			end = len(buf)
		}
		if start > end {
			start = end
		}
		rep := []rune(replacement)
		newBuf := make([]rune, 0, start+len(rep)+(len(buf)-end))
		newBuf = append(newBuf, buf[:start]...)
		newBuf = append(newBuf, rep...)
		newBuf = append(newBuf, buf[end:]...)
		return newBuf, start + len(rep)
	}

	replaceSpan := func(start, end int, replacement string) {
		oldLen := len(buf)
		if cursor > 0 {
			_, _ = io.WriteString(p.w, strings.Repeat("\b", cursor))
		}
		newBuf, newCursor := spliceBuf(start, end, replacement)
		_, _ = io.WriteString(p.w, string(newBuf))
		if diff := oldLen - len(newBuf); diff > 0 {
			_, _ = io.WriteString(p.w, strings.Repeat(" ", diff)+strings.Repeat("\b", diff))
		}
		if newCursor < len(newBuf) {
			_, _ = io.WriteString(p.w, strings.Repeat("\b", len(newBuf)-newCursor))
		}
		buf = newBuf
		cursor = newCursor
	}

	reprintPromptAndLine := func() {
		_, _ = io.WriteString(p.w, "\r\n"+prompt+string(buf))
		if cursor < len(buf) {
			_, _ = io.WriteString(p.w, strings.Repeat("\b", len(buf)-cursor))
		}
	}

	candidateText := func(c CompletionCandidate, replaceEnd int) string {
		text := c.Value
		if c.AppendSuffix == "" {
			return text
		}
		if c.AppendSuffix == " " && replaceEnd < len(buf) && buf[replaceEnd] == ' ' {
			return text
		}
		if strings.HasSuffix(text, c.AppendSuffix) {
			return text
		}
		return text + c.AppendSuffix
	}

	handleTab := func(dir int) {
		if interactive == nil {
			return
		}
		profile := currentProfile()
		if profile.Mode == CompletionNone {
			return
		}
		if dir < 0 && profile.Mode != CompletionCycle {
			return
		}

		switch profile.Mode {
		case CompletionCycle:
			if cycle == nil {
				res := interactive.Complete(ctx, string(buf), cursor)
				if len(res.Candidates) == 0 {
					if profile.BellOnAmbiguous {
						_, _ = io.WriteString(p.w, "\a")
					}
					return
				}
				idx := 0
				if dir < 0 {
					idx = len(res.Candidates) - 1
				}
				text := candidateText(res.Candidates[idx], res.ReplaceEnd)
				replaceSpan(res.ReplaceStart, res.ReplaceEnd, text)
				if len(res.Candidates) > 1 {
					cycle = &cycleSession{
						replaceStart: res.ReplaceStart,
						replaceEnd:   res.ReplaceStart + len([]rune(text)),
						candidates:   res.Candidates,
						index:        idx,
					}
				}
				return
			}
			cycle.index = (cycle.index + dir + len(cycle.candidates)) % len(cycle.candidates)
			text := candidateText(cycle.candidates[cycle.index], cycle.replaceEnd)
			replaceSpan(cycle.replaceStart, cycle.replaceEnd, text)
			cycle.replaceEnd = cycle.replaceStart + len([]rune(text))

		case CompletionCisco:
			res := interactive.Complete(ctx, string(buf), cursor)
			if len(res.Candidates) == 0 {
				if res.Notice != "" {
					_, _ = io.WriteString(p.w, "\r\n"+normalizeCRLF(res.Notice))
					reprintPromptAndLine()
				} else if profile.BellOnAmbiguous {
					_, _ = io.WriteString(p.w, "\a")
				}
				return
			}
			if len(res.Candidates) == 1 {
				text := candidateText(res.Candidates[0], res.ReplaceEnd)
				buf, cursor = spliceBuf(res.ReplaceStart, res.ReplaceEnd, text)
				reprintPromptAndLine()
				return
			}
			allAllowLCP := true
			for _, c := range res.Candidates {
				if !c.AllowLCP {
					allAllowLCP = false
					break
				}
			}
			if allAllowLCP {
				lcp := longestCommonPrefix(res.Candidates, res.CaseInsensitive)
				curTok := ""
				if res.ReplaceStart >= 0 && res.ReplaceEnd <= len(buf) && res.ReplaceStart <= res.ReplaceEnd {
					curTok = string(buf[res.ReplaceStart:res.ReplaceEnd])
				}
				if len([]rune(lcp)) > len([]rune(curTok)) {
					buf, cursor = spliceBuf(res.ReplaceStart, res.ReplaceEnd, lcp)
					reprintPromptAndLine()
					return
				}
			}
			if profile.BellOnAmbiguous {
				_, _ = io.WriteString(p.w, "\a")
			}

		case CompletionPANOS:
			res := interactive.Complete(ctx, string(buf), cursor)
			if len(res.Candidates) == 0 {
				if res.Notice != "" {
					_, _ = io.WriteString(p.w, "\r\n"+normalizeCRLF(res.Notice))
					reprintPromptAndLine()
				} else if res.Executable {
					table := formatHelpTable(nil, true, res.ExecutableHint, false, p.cols())
					if table != "" {
						_, _ = io.WriteString(p.w, "\r\n"+table)
					}
					reprintPromptAndLine()
				} else if profile.BellOnAmbiguous {
					_, _ = io.WriteString(p.w, "\a")
				}
				return
			}
			if len(res.Candidates) == 1 {
				text := candidateText(res.Candidates[0], res.ReplaceEnd)
				replaceSpan(res.ReplaceStart, res.ReplaceEnd, text)
				return
			}
			lcp := longestCommonPrefix(res.Candidates, res.CaseInsensitive)
			curTok := ""
			if res.ReplaceStart >= 0 && res.ReplaceEnd <= len(buf) && res.ReplaceStart <= res.ReplaceEnd {
				curTok = string(buf[res.ReplaceStart:res.ReplaceEnd])
			}
			if len([]rune(lcp)) > len([]rune(curTok)) {
				buf, cursor = spliceBuf(res.ReplaceStart, res.ReplaceEnd, lcp)
			}
			table := formatHelpTable(res.Candidates, res.Executable, res.ExecutableHint, false, p.cols())
			if table != "" {
				_, _ = io.WriteString(p.w, "\r\n"+table)
			}
			reprintPromptAndLine()

		case CompletionBash:
			res := interactive.Complete(ctx, string(buf), cursor)
			if len(res.Candidates) == 0 {
				if profile.BellOnAmbiguous {
					_, _ = io.WriteString(p.w, "\a")
				}
				lastWasTab = false
				return
			}
			if len(res.Candidates) == 1 {
				text := candidateText(res.Candidates[0], res.ReplaceEnd)
				replaceSpan(res.ReplaceStart, res.ReplaceEnd, text)
				lastWasTab = false
				return
			}
			lcp := longestCommonPrefix(res.Candidates, res.CaseInsensitive)
			curTok := ""
			if res.ReplaceStart >= 0 && res.ReplaceEnd <= len(buf) && res.ReplaceStart <= res.ReplaceEnd {
				curTok = string(buf[res.ReplaceStart:res.ReplaceEnd])
			}
			if len([]rune(lcp)) > len([]rune(curTok)) {
				replaceSpan(res.ReplaceStart, res.ReplaceEnd, lcp)
				if profile.BellOnAmbiguous {
					_, _ = io.WriteString(p.w, "\a")
				}
				lastWasTab = true
				return
			}
			if lastWasTab {
				grid := formatColumns(candidateDisplayNames(res.Candidates), p.cols())
				if grid != "" {
					_, _ = io.WriteString(p.w, "\r\n"+grid)
				}
				reprintPromptAndLine()
				lastWasTab = false
				return
			}
			if profile.BellOnAmbiguous {
				_, _ = io.WriteString(p.w, "\a")
			}
			lastWasTab = true
		}
	}

	moveLeft := func() {
		resetCompletionState()
		if cursor > 0 {
			_, _ = io.WriteString(p.w, "\b")
			cursor--
		}
	}

	moveRight := func() {
		resetCompletionState()
		if cursor < len(buf) {
			_, _ = io.WriteString(p.w, string(buf[cursor]))
			cursor++
		}
	}

	moveHome := func() {
		resetCompletionState()
		if cursor > 0 {
			_, _ = io.WriteString(p.w, strings.Repeat("\b", cursor))
			cursor = 0
		}
	}

	moveEnd := func() {
		resetCompletionState()
		if cursor < len(buf) {
			_, _ = io.WriteString(p.w, string(buf[cursor:]))
			cursor = len(buf)
		}
	}

	deleteAtCursor := func() {
		resetCompletionState()
		if cursor < len(buf) {
			buf = append(buf[:cursor], buf[cursor+1:]...)
			tail := string(buf[cursor:])
			_, _ = io.WriteString(p.w, tail+" "+strings.Repeat("\b", len(buf)-cursor+1))
		}
	}

	histUp := func() {
		resetCompletionState()
		if len(p.history) == 0 || histIdx == 0 {
			return
		}
		if histIdx == len(p.history) {
			draft = string(buf)
		}
		histIdx--
		replaceLine(p.history[histIdx])
	}

	histDown := func() {
		resetCompletionState()
		if histIdx >= len(p.history) {
			return
		}
		histIdx++
		if histIdx == len(p.history) {
			replaceLine(draft)
		} else {
			replaceLine(p.history[histIdx])
		}
	}

	for {
		b, err := p.r.ReadByte()
		if err != nil {
			return "", false, err
		}
		if p.skipNextLF {
			p.skipNextLF = false
			if b == '\n' || b == 0 {
				continue
			}
		}

		switch b {
		case '\r':
			resetCompletionState()
			p.skipNextLF = true
			if !p.noEcho {
				_, _ = io.WriteString(p.w, "\r\n")
			}
			res := string(buf)
			p.pushHistory(res)
			return res, false, nil

		case '\n':
			resetCompletionState()
			if !p.noEcho {
				_, _ = io.WriteString(p.w, "\r\n")
			}
			res := string(buf)
			p.pushHistory(res)
			return res, false, nil

		case 0x09: // Tab
			handleTab(1)

		case 0x00: // Ctrl+Space
			resetCompletionState()
			if interactive != nil && currentProfile().CtrlSpaceLists {
				res := interactive.Complete(ctx, string(buf), cursor)
				if len(res.Candidates) == 1 {
					text := candidateText(res.Candidates[0], res.ReplaceEnd)
					replaceSpan(res.ReplaceStart, res.ReplaceEnd, text)
				} else if len(res.Candidates) > 1 {
					grid := formatColumns(candidateDisplayNames(res.Candidates), p.cols())
					if grid != "" {
						_, _ = io.WriteString(p.w, "\r\n"+grid)
					}
					reprintPromptAndLine()
				} else if currentProfile().BellOnAmbiguous {
					_, _ = io.WriteString(p.w, "\a")
				}
			}

		case 0x03: // Ctrl+C
			resetCompletionState()
			_, _ = io.WriteString(p.w, "^C\r\n")
			return "", true, nil

		case 0x04: // Ctrl+D
			resetCompletionState()
			if len(buf) == 0 {
				_, _ = io.WriteString(p.w, "\r\n")
				return "", false, io.EOF
			}
			deleteAtCursor()

		case 0x7f, 0x08: // DEL / Backspace
			resetCompletionState()
			if cursor > 0 {
				buf = append(buf[:cursor-1], buf[cursor:]...)
				cursor--
				if !p.noEcho {
					tail := string(buf[cursor:])
					_, _ = io.WriteString(p.w, "\b"+tail+" "+strings.Repeat("\b", len(buf)-cursor+1))
				}
			}

		case 0x01: // Ctrl+A (Home)
			moveHome()

		case 0x05: // Ctrl+E (End)
			moveEnd()

		case 0x0c: // Ctrl+L (Clear screen)
			resetCompletionState()
			_, _ = io.WriteString(p.w, "\x1b[2J\x1b[H"+prompt+string(buf))
			if cursor < len(buf) {
				_, _ = io.WriteString(p.w, strings.Repeat("\b", len(buf)-cursor))
			}

		case 0x15: // Ctrl+U (Clear line)
			resetCompletionState()
			replaceLine("")

		case 0x17: // Ctrl+W (Delete previous word)
			resetCompletionState()
			if cursor > 0 {
				start := cursor
				for start > 0 && buf[start-1] == ' ' {
					start--
				}
				for start > 0 && buf[start-1] != ' ' {
					start--
				}
				replaceSpan(start, cursor, "")
			}

		case 0x1a: // Ctrl+Z
			resetCompletionState()
			if ctrlHandler != nil {
				if handled, out, clearLine := ctrlHandler.HandleControlKey(ctx, 0x1a, string(buf)); handled {
					if out != "" {
						_, _ = io.WriteString(p.w, "\r\n"+normalizeCRLF(out))
					}
					if clearLine {
						_, _ = io.WriteString(p.w, "\r\n")
						return "", true, nil
					}
					reprintPromptAndLine()
				}
			}

		case 0x1b: // Escape sequence
			next, err := p.r.ReadByte()
			if err != nil {
				return "", false, err
			}
			switch next {
			case '[':
				var seq []byte
				for len(seq) < 16 {
					c, err := p.r.ReadByte()
					if err != nil {
						return "", false, err
					}
					seq = append(seq, c)
					if c >= 0x40 && c <= 0x7e {
						break
					}
				}
				switch string(seq) {
				case "A":
					histUp()
				case "B":
					histDown()
				case "C":
					moveRight()
				case "D":
					moveLeft()
				case "H", "1~", "7~":
					moveHome()
				case "F", "4~", "8~":
					moveEnd()
				case "3~":
					deleteAtCursor()
				case "Z": // Shift+Tab
					handleTab(-1)
				}
			case 'O':
				f, err := p.r.ReadByte()
				if err != nil {
					return "", false, err
				}
				switch f {
				case 'A':
					histUp()
				case 'B':
					histDown()
				case 'C':
					moveRight()
				case 'D':
					moveLeft()
				case 'H':
					moveHome()
				case 'F':
					moveEnd()
				}
			}

		default:
			if b < 0x20 {
				continue
			}

			// Immediate context-sensitive help on '?' (Cisco IOS, Palo Alto PAN-OS).
			if b == '?' && interactive != nil && helper != nil && currentProfile().ImmediateHelpKey {
				resetCompletionState()
				hr := helper.Help(ctx, string(buf), cursor)
				if hr.EchoQuestion {
					_, _ = io.WriteString(p.w, "?")
				}
				if hr.ErrorText != "" {
					_, _ = io.WriteString(p.w, "\r\n"+normalizeCRLF(hr.ErrorText))
				} else if len(hr.Entries) > 0 || hr.Executable {
					table := formatHelpTable(hr.Entries, hr.Executable, hr.ExecutableHint, hr.Compact, p.cols())
					if table != "" {
						_, _ = io.WriteString(p.w, "\r\n"+table)
					}
				}
				reprintPromptAndLine()
				continue
			}

			// PAN-OS Space auto-completion for unambiguous static keywords.
			if b == ' ' && interactive != nil && currentProfile().SpaceCompletesKeyword &&
				cursor > 0 && buf[cursor-1] != ' ' && !inOpenQuotes(buf[:cursor]) {
				resetCompletionState()
				res := interactive.Complete(ctx, string(buf), cursor)
				if len(res.Candidates) == 1 && res.Candidates[0].IsKeyword {
					text := res.Candidates[0].Value
					if res.ReplaceEnd >= len(buf) || buf[res.ReplaceEnd] != ' ' {
						text += " "
					}
					replaceSpan(res.ReplaceStart, res.ReplaceEnd, text)
					continue
				}
			}

			resetCompletionState()
			r := rune(b)
			if b >= 0x80 {
				_ = p.r.UnreadByte()
				var readErr error
				r, _, readErr = p.r.ReadRune()
				if readErr != nil {
					return "", false, readErr
				}
			}
			if cursor == len(buf) {
				buf = append(buf, r)
				cursor++
				if !p.noEcho {
					_, _ = io.WriteString(p.w, string(r))
				}
			} else {
				buf = append(buf, 0)
				copy(buf[cursor+1:], buf[cursor:])
				buf[cursor] = r
				tail := string(buf[cursor:])
				cursor++
				if !p.noEcho {
					_, _ = io.WriteString(p.w, tail+strings.Repeat("\b", len(buf)-cursor))
				}
			}
		}
	}
}

func normalizeCRLF(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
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
