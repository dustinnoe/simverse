package sshserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"sync/atomic"
	"testing"
)

type stubSession struct {
	prompt  string
	profile InteractiveProfile
	compFn  func(line string, cursor int) CompletionResult
	helpFn  func(line string, cursor int) HelpResult
	ctrlFn  func(key byte, line string) (bool, string, bool)
}

func (s *stubSession) Banner() string                                    { return "" }
func (s *stubSession) Prompt() string                                    { return s.prompt }
func (s *stubSession) Exec(_ context.Context, _ string) (string, bool)   { return "", false }
func (s *stubSession) InteractiveProfile() InteractiveProfile            { return s.profile }
func (s *stubSession) Complete(_ context.Context, line string, cur int) CompletionResult {
	if s.compFn != nil {
		return s.compFn(line, cur)
	}
	return CompletionResult{}
}
func (s *stubSession) Help(_ context.Context, line string, cur int) HelpResult {
	if s.helpFn != nil {
		return s.helpFn(line, cur)
	}
	return HelpResult{}
}
func (s *stubSession) HandleControlKey(_ context.Context, key byte, line string) (bool, string, bool) {
	if s.ctrlFn != nil {
		return s.ctrlFn(key, line)
	}
	return false, "", false
}

type plainSession struct{}

func (plainSession) Banner() string                                  { return "" }
func (plainSession) Prompt() string                                  { return "$ " }
func (plainSession) Exec(_ context.Context, _ string) (string, bool) { return "", false }

func runLineReader(t *testing.T, sess SessionHandler, prompt, input string, cols int) (string, bool, string) {
	t.Helper()
	var out bytes.Buffer
	var tc atomic.Int32
	tc.Store(int32(cols))
	r := &ptyLineReader{
		r:        bufio.NewReader(strings.NewReader(input)),
		w:        &out,
		sess:     sess,
		termCols: &tc,
	}
	line, canceled, err := r.ReadLine(context.Background(), prompt)
	if err != nil {
		t.Fatalf("ReadLine returned error: %v", err)
	}
	return line, canceled, out.String()
}

func TestPtyLineReader_BashDoubleTabAndLCP(t *testing.T) {
	sess := &stubSession{
		prompt: "u@h:~$ ",
		profile: InteractiveProfile{
			Mode:            CompletionBash,
			BellOnAmbiguous: true,
		},
		compFn: func(line string, cursor int) CompletionResult {
			prefix := line[:cursor]
			if strings.HasPrefix("hostname", prefix) && strings.HasPrefix("hosts", prefix) {
				return CompletionResult{
					ReplaceStart: 0,
					ReplaceEnd:   cursor,
					Candidates: []CompletionCandidate{
						{Value: "hostname", Display: "hostname", AppendSuffix: " "},
						{Value: "hosts", Display: "hosts", AppendSuffix: " "},
					},
				}
			}
			return CompletionResult{}
		},
	}

	// 1st Tab extends "h" -> "host" + BEL; 2nd Tab prints column list and reprints prompt; then type "s\r".
	line, canceled, wire := runLineReader(t, sess, "u@h:~$ ", "h\t\ts\r", 80)
	if canceled {
		t.Fatalf("unexpected cancel")
	}
	if line != "hosts" {
		t.Fatalf("expected line %q, got %q", "hosts", line)
	}
	if !strings.Contains(wire, "\a") {
		t.Fatalf("expected bell on ambiguous 1st Tab, wire=%q", wire)
	}
	if !strings.Contains(wire, "hostname") || !strings.Contains(wire, "hosts") {
		t.Fatalf("expected 2nd Tab candidate list, wire=%q", wire)
	}
	if !strings.Contains(wire, "\r\nu@h:~$ host") {
		t.Fatalf("expected prompt reprint after 2nd Tab, wire=%q", wire)
	}
}

func TestPtyLineReader_BashMidLineCompletion(t *testing.T) {
	sess := &stubSession{
		prompt: "$ ",
		profile: InteractiveProfile{
			Mode:            CompletionBash,
			BellOnAmbiguous: true,
		},
		compFn: func(line string, cursor int) CompletionResult {
			// Cursor right after "/etc/pas" in "cat /etc/pas | wc"
			if line[:cursor] == "cat /etc/pas" {
				return CompletionResult{
					ReplaceStart: 4,
					ReplaceEnd:   cursor,
					Candidates: []CompletionCandidate{
						{Value: "/etc/passwd", AppendSuffix: " "},
					},
				}
			}
			return CompletionResult{}
		},
	}

	// Type "cat /etc/pas | wc", move left 5 times (before " | wc"), hit Tab, hit Enter.
	input := "cat /etc/pas | wc" + strings.Repeat("\x1b[D", 5) + "\t\r"
	line, _, _ := runLineReader(t, sess, "$ ", input, 80)
	// Should NOT insert duplicate space before " | wc".
	if line != "cat /etc/passwd | wc" {
		t.Fatalf("expected %q, got %q", "cat /etc/passwd | wc", line)
	}
}

func TestPtyLineReader_CiscoReprintAndQuestionHelp(t *testing.T) {
	sess := &stubSession{
		prompt: "sw01#",
		profile: InteractiveProfile{
			Mode:             CompletionCisco,
			ImmediateHelpKey: true,
			BellOnAmbiguous:  true,
		},
		compFn: func(line string, cursor int) CompletionResult {
			switch line[:cursor] {
			case "sh":
				return CompletionResult{
					ReplaceStart:    0,
					ReplaceEnd:      2,
					CaseInsensitive: true,
					Candidates:      []CompletionCandidate{{Value: "show", AppendSuffix: " ", IsKeyword: true}},
				}
			case "show ":
				return CompletionResult{
					ReplaceStart:    5,
					ReplaceEnd:      5,
					CaseInsensitive: true,
					Candidates: []CompletionCandidate{
						{Value: "running-config", Description: "Running config"},
						{Value: "version", Description: "System version"},
					},
				}
			}
			return CompletionResult{}
		},
		helpFn: func(line string, cursor int) HelpResult {
			return HelpResult{
				EchoQuestion: true,
				Entries: []CompletionCandidate{
					{Value: "running-config", Description: "Running config"},
					{Value: "version", Description: "System version"},
				},
			}
		},
	}

	// "sh\t" reprints "\r\nsw01#show "; next "\t" is ambiguous -> BEL (no list); "?" prints help table + reprints prompt.
	line, _, wire := runLineReader(t, sess, "sw01#", "sh\t\t?v\r", 80)
	if line != "show v" {
		t.Fatalf("expected %q, got %q", "show v", line)
	}
	if !strings.Contains(wire, "\r\nsw01#show ") {
		t.Fatalf("expected Cisco newline prompt reprint on unique Tab, wire=%q", wire)
	}
	if !strings.Contains(wire, "\a") {
		t.Fatalf("expected BEL on ambiguous Cisco Tab, wire=%q", wire)
	}
	if !strings.Contains(wire, "?\r\n") || !strings.Contains(wire, "running-config") || !strings.Contains(wire, "System version") {
		t.Fatalf("expected Cisco immediate '?' help output, wire=%q", wire)
	}
}

func TestPtyLineReader_PANOSImmediateListAndSpaceComplete(t *testing.T) {
	sess := &stubSession{
		prompt: "admin@fw01> ",
		profile: InteractiveProfile{
			Mode:                  CompletionPANOS,
			ImmediateHelpKey:      true,
			SpaceCompletesKeyword: true,
			BellOnAmbiguous:       true,
		},
		compFn: func(line string, cursor int) CompletionResult {
			switch line[:cursor] {
			case "sh":
				return CompletionResult{
					ReplaceStart:    0,
					ReplaceEnd:      2,
					CaseInsensitive: true,
					Candidates:      []CompletionCandidate{{Value: "show", AppendSuffix: " ", IsKeyword: true}},
				}
			case "show ":
				return CompletionResult{
					ReplaceStart:    5,
					ReplaceEnd:      5,
					CaseInsensitive: true,
					Candidates: []CompletionCandidate{
						{Value: "running", Description: "Show running config", IsKeyword: true},
						{Value: "system", Description: "Show system state", IsKeyword: true},
					},
				}
			}
			return CompletionResult{}
		},
	}

	// Space expands "sh" -> "show " inline; 1st Tab immediately lists running & system without requiring a 2nd Tab.
	line, _, wire := runLineReader(t, sess, "admin@fw01> ", "sh \tsys\r", 80)
	if line != "show sys" {
		t.Fatalf("expected %q, got %q", "show sys", line)
	}
	if !strings.Contains(wire, "Show running config") || !strings.Contains(wire, "Show system state") {
		t.Fatalf("expected PAN-OS 1st-Tab immediate description list, wire=%q", wire)
	}
	if !strings.Contains(wire, "\r\nadmin@fw01> show ") {
		t.Fatalf("expected prompt reprint after PAN-OS ambiguous Tab, wire=%q", wire)
	}
}

func TestPtyLineReader_CycleForwardBackwardAndCtrlSpace(t *testing.T) {
	sess := &stubSession{
		prompt: `PS C:\> `,
		profile: InteractiveProfile{
			Mode:            CompletionCycle,
			CtrlSpaceLists:  true,
			BellOnAmbiguous: true,
		},
		compFn: func(line string, cursor int) CompletionResult {
			return CompletionResult{
				ReplaceStart:    0,
				ReplaceEnd:      cursor,
				CaseInsensitive: true,
				Candidates: []CompletionCandidate{
					{Value: "Get-Content"},
					{Value: "Get-HotFix"},
					{Value: "Get-Service"},
				},
			}
		},
	}

	// Tab -> Get-Content, Tab -> Get-HotFix, Tab -> Get-Service, Shift+Tab -> Get-HotFix.
	line, _, wire := runLineReader(t, sess, `PS C:\> `, "get-\t\t\t\x1b[Z\r", 80)
	if line != "Get-HotFix" {
		t.Fatalf("expected %q, got %q", "Get-HotFix", line)
	}
	if strings.Contains(wire, "\r\nGet-Content") {
		t.Fatalf("cycle mode should not print candidate list on Tab, wire=%q", wire)
	}

	// Ctrl+Space prints candidate grid and keeps line intact.
	line2, _, wire2 := runLineReader(t, sess, `PS C:\> `, "get-\x00\r", 80)
	if line2 != "get-" {
		t.Fatalf("expected %q, got %q", "get-", line2)
	}
	if !strings.Contains(wire2, "Get-Content") || !strings.Contains(wire2, "Get-Service") {
		t.Fatalf("expected Ctrl+Space candidate grid, wire=%q", wire2)
	}
}

func TestPtyLineReader_CtrlW_CtrlZ_AndPlainSessionCompat(t *testing.T) {
	// Ctrl+W deletes previous word, plain SessionHandler ignores Tab and treats '?' literally.
	line, _, _ := runLineReader(t, plainSession{}, "$ ", "hello world\x17there?\t\r", 80)
	if line != "hello there?" {
		t.Fatalf("expected %q, got %q", "hello there?", line)
	}

	// Ctrl+Z triggers ControlKeyHandler and cancels line so shell reprints updated prompt.
	ctrlCalled := false
	sess := &stubSession{
		prompt: "sw01(config)#",
		ctrlFn: func(key byte, _ string) (bool, string, bool) {
			if key == 0x1a {
				ctrlCalled = true
				return true, "%SYS-5-CONFIG_I: Configured from console by console", true
			}
			return false, "", false
		},
	}
	_, canceled, wire := runLineReader(t, sess, "sw01(config)#", "partial\x1a", 80)
	if !ctrlCalled || !canceled {
		t.Fatalf("expected Ctrl+Z to be handled and cancel line (called=%v canceled=%v)", ctrlCalled, canceled)
	}
	if !strings.Contains(wire, "%SYS-5-CONFIG_I") {
		t.Fatalf("expected Ctrl+Z output, wire=%q", wire)
	}
}

func TestParsePTYAndWindowChangeWidth(t *testing.T) {
	var ptyPayload bytes.Buffer
	term := "xterm-256color"
	_ = binary.Write(&ptyPayload, binary.BigEndian, uint32(len(term)))
	ptyPayload.WriteString(term)
	_ = binary.Write(&ptyPayload, binary.BigEndian, uint32(132))
	_ = binary.Write(&ptyPayload, binary.BigEndian, uint32(40))
	if got := parsePTYWidth(ptyPayload.Bytes()); got != 132 {
		t.Fatalf("expected pty width 132, got %d", got)
	}

	var winPayload bytes.Buffer
	_ = binary.Write(&winPayload, binary.BigEndian, uint32(100))
	_ = binary.Write(&winPayload, binary.BigEndian, uint32(30))
	if got := parseWindowChangeWidth(winPayload.Bytes()); got != 100 {
		t.Fatalf("expected window-change width 100, got %d", got)
	}
}

func buildPTYPayload(term string, cols, rows uint32, modes []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(term)))
	buf.WriteString(term)
	_ = binary.Write(&buf, binary.BigEndian, cols)
	_ = binary.Write(&buf, binary.BigEndian, rows)
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // width px
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // height px
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(modes)))
	buf.Write(modes)
	return buf.Bytes()
}

func TestParsePTYEcho(t *testing.T) {
	// Default (no modes) -> echo enabled.
	if !parsePTYEcho(buildPTYPayload("xterm", 80, 24, nil)) {
		t.Fatalf("expected echo=true when terminal modes are empty")
	}

	// Opcode 53 (ECHO) = 0 -> echo disabled.
	var noEchoModes bytes.Buffer
	noEchoModes.WriteByte(53)
	_ = binary.Write(&noEchoModes, binary.BigEndian, uint32(0))
	noEchoModes.WriteByte(0) // TTY_OP_END
	if parsePTYEcho(buildPTYPayload("xterm", 80, 24, noEchoModes.Bytes())) {
		t.Fatalf("expected echo=false when PTY opcode 53 is 0")
	}

	// Opcode 53 (ECHO) = 1 -> echo enabled.
	var echoModes bytes.Buffer
	echoModes.WriteByte(53)
	_ = binary.Write(&echoModes, binary.BigEndian, uint32(1))
	echoModes.WriteByte(0) // TTY_OP_END
	if !parsePTYEcho(buildPTYPayload("xterm", 80, 24, echoModes.Bytes())) {
		t.Fatalf("expected echo=true when PTY opcode 53 is 1")
	}

	// Verify ptyLineReader suppresses input echo when noEcho=true.
	var out bytes.Buffer
	r := &ptyLineReader{
		r:      bufio.NewReader(strings.NewReader("show version\n")),
		w:      &out,
		noEcho: true,
	}
	line, canceled, err := r.ReadLine(context.Background(), "fw01 # ")
	if err != nil || canceled || line != "show version" {
		t.Fatalf("unexpected ReadLine result: line=%q canceled=%v err=%v", line, canceled, err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected zero echoed bytes with noEcho=true, got %q", out.String())
	}
}
