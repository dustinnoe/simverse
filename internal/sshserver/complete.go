package sshserver

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
)

// CompletionMode defines the interactive terminal behavior for Tab completion.
type CompletionMode int

const (
	// CompletionNone disables interactive Tab completion.
	CompletionNone CompletionMode = iota
	// CompletionBash implements GNU Readline behavior: inline unique match,
	// 1st Tab expands LCP + bell, 2nd Tab prints a multi-column grid and reprints the prompt.
	CompletionBash
	// CompletionCisco implements Cisco IOS CLI behavior: unique match reprints
	// the prompt and completed command on a new line; ambiguous Tab rings the bell
	// without listing candidates (users press '?' for context-sensitive help).
	CompletionCisco
	// CompletionPANOS implements Palo Alto PAN-OS CLI behavior: unique match completes
	// inline; ambiguous Tab expands LCP and immediately lists candidates with
	// descriptions on the first Tab, then reprints the prompt.
	CompletionPANOS
	// CompletionCycle implements Windows cmd.exe / PowerShell behavior: Tab cycles
	// forward and Shift+Tab cycles backward inline without printing a list.
	CompletionCycle
)

// InteractiveProfile describes how an SSH session handles Tab, Shift+Tab, '?',
// Space, and control keys in an interactive PTY.
type InteractiveProfile struct {
	Mode                  CompletionMode
	ImmediateHelpKey      bool // Intercept '?' immediately without requiring Enter
	SpaceCompletesKeyword bool // Auto-complete unambiguous static keywords on Space (PAN-OS)
	CtrlSpaceLists        bool // List candidates on Ctrl+Space (PowerShell PSReadLine)
	BellOnAmbiguous       bool // Emit BEL (\a) when no match or ambiguous 1st Tab
}

// CompletionCandidate represents a single candidate completion for the active token.
type CompletionCandidate struct {
	Value        string // Exact text to splice into [ReplaceStart:ReplaceEnd]
	Display      string // Optional label for candidate lists (defaults to Value)
	Description  string // Optional description for Cisco/PAN-OS help tables
	AppendSuffix string // Trailing text on unique/committed match (e.g. " ", "/", "\\")
	IsKeyword    bool   // Eligible for PAN-OS Space auto-completion
	AllowLCP     bool   // Permits partial common-prefix expansion in CompletionCisco mode
}

// CompletionResult is returned by an InteractiveSessionHandler for a Tab request.
type CompletionResult struct {
	ReplaceStart    int // Rune offset where the active token starts
	ReplaceEnd      int // Rune offset where replacement ends (typically cursor)
	Candidates      []CompletionCandidate
	CaseInsensitive bool
	Executable      bool   // True when the buffer so far is already an executable command
	ExecutableHint  string // Hint line shown when Executable is true (e.g. "<cr>" or "<Enter>  Finish input")
	Notice          string // Optional message printed when there are no candidates
}

// HelpResult is returned by a HelpSessionHandler when '?' is pressed in a PTY.
type HelpResult struct {
	Entries        []CompletionCandidate
	Compact        bool   // Compact single/wrapped keyword row (Cisco mid-word help) vs 2-col table
	EchoQuestion   bool   // Echo '?' before newline (Cisco IOS style)
	Executable     bool   // Include ExecutableHint at the bottom of the table
	ExecutableHint string // Defaults to "<cr>"
	ErrorText      string // Optional error message (e.g. "% Unrecognized command")
}

// InteractiveSessionHandler is an optional extension to SessionHandler that enables
// shell-authentic interactive Tab completion over PTY channels.
type InteractiveSessionHandler interface {
	SessionHandler
	InteractiveProfile() InteractiveProfile
	Complete(ctx context.Context, line string, cursor int) CompletionResult
}

// HelpSessionHandler is an optional extension to SessionHandler for CLIs (such as
// Cisco IOS and Palo Alto PAN-OS) where '?' provides immediate inline help.
type HelpSessionHandler interface {
	Help(ctx context.Context, line string, cursor int) HelpResult
}

// ControlKeyHandler is an optional extension to SessionHandler for shell-specific
// control keys (such as Ctrl+Z exiting configuration mode in Cisco IOS).
type ControlKeyHandler interface {
	HandleControlKey(ctx context.Context, key byte, line string) (handled bool, output string, clearLine bool)
}

func longestCommonPrefix(candidates []CompletionCandidate, caseInsensitive bool) string {
	if len(candidates) == 0 {
		return ""
	}
	prefix := []rune(candidates[0].Value)
	for _, c := range candidates[1:] {
		other := []rune(c.Value)
		limit := len(prefix)
		if len(other) < limit {
			limit = len(other)
		}
		matched := 0
		for matched < limit {
			a, b := prefix[matched], other[matched]
			if caseInsensitive {
				a, b = unicode.ToLower(a), unicode.ToLower(b)
			}
			if a != b {
				break
			}
			matched++
		}
		prefix = prefix[:matched]
		if len(prefix) == 0 {
			return ""
		}
	}
	return string(prefix)
}

func candidateDisplayNames(candidates []CompletionCandidate) []string {
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c.Display != "" {
			out = append(out, c.Display)
		} else {
			out = append(out, c.Value)
		}
	}
	return out
}

func formatColumns(items []string, width int) string {
	if len(items) == 0 {
		return ""
	}
	if width < 20 {
		width = 80
	}
	maxLen := 0
	for _, item := range items {
		if n := len([]rune(item)); n > maxLen {
			maxLen = n
		}
	}
	colWidth := maxLen + 2
	if colWidth > width {
		return strings.Join(items, "\r\n")
	}
	cols := width / colWidth
	if cols < 1 {
		cols = 1
	}
	rows := (len(items) + cols - 1) / cols
	var b strings.Builder
	for r := 0; r < rows; r++ {
		if r > 0 {
			b.WriteString("\r\n")
		}
		for c := 0; c < cols; c++ {
			idx := c*rows + r
			if idx >= len(items) {
				continue
			}
			item := items[idx]
			b.WriteString(item)
			// Only pad if another column exists on this row.
			if (c+1)*rows+r < len(items) {
				pad := colWidth - len([]rune(item))
				if pad < 1 {
					pad = 1
				}
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
	}
	return b.String()
}

func formatHelpTable(entries []CompletionCandidate, executable bool, executableHint string, compact bool, width int) string {
	if width < 20 {
		width = 80
	}
	if compact {
		names := candidateDisplayNames(entries)
		if len(names) == 0 {
			return ""
		}
		var b strings.Builder
		lineLen := 0
		for i, name := range names {
			nLen := len([]rune(name))
			if i > 0 {
				if lineLen+2+nLen > width {
					b.WriteString("\r\n")
					lineLen = 0
				} else {
					b.WriteString("  ")
					lineLen += 2
				}
			}
			b.WriteString(name)
			lineLen += nLen
		}
		return b.String()
	}

	maxLabel := 0
	for _, e := range entries {
		label := e.Display
		if label == "" {
			label = e.Value
		}
		if n := len([]rune(label)); n > maxLabel {
			maxLabel = n
		}
	}
	colWidth := maxLabel + 2
	if colWidth < 16 {
		colWidth = 16
	}
	if colWidth > 32 {
		colWidth = 32
	}

	var lines []string
	for _, e := range entries {
		label := e.Display
		if label == "" {
			label = e.Value
		}
		if e.Description == "" {
			lines = append(lines, "  "+label)
			continue
		}
		pad := colWidth - len([]rune(label))
		if pad < 2 {
			pad = 2
		}
		lines = append(lines, fmt.Sprintf("  %s%s%s", label, strings.Repeat(" ", pad), e.Description))
	}
	if executable {
		hint := executableHint
		if hint == "" {
			hint = "<cr>"
		}
		lines = append(lines, "  "+hint)
	}
	return strings.Join(lines, "\r\n")
}

// parsePTYWidth parses the terminal column count from an RFC 4254 pty-req payload.
func parsePTYWidth(payload []byte) int {
	if len(payload) < 4 {
		return 80
	}
	termLen := binary.BigEndian.Uint32(payload[:4])
	off := 4 + int(termLen)
	if off+4 > len(payload) {
		return 80
	}
	cols := int(binary.BigEndian.Uint32(payload[off : off+4]))
	if cols <= 0 {
		return 80
	}
	return cols
}

// parsePTYEcho parses the RFC 4254 Section 8 encoded terminal modes in a pty-req
// payload and reports whether local character echo (opcode 53, ECHO) is enabled.
// Echo defaults to true when the mode string is empty or omits opcode 53.
func parsePTYEcho(payload []byte) bool {
	if len(payload) < 4 {
		return true
	}
	termLen := int(binary.BigEndian.Uint32(payload[:4]))
	// Payload layout: string TERM, uint32 cols, uint32 rows, uint32 w_px, uint32 h_px, string modes.
	off := 4 + termLen + 16
	if off < 20 || off+4 > len(payload) {
		return true
	}
	modesLen := int(binary.BigEndian.Uint32(payload[off : off+4]))
	off += 4
	if modesLen <= 0 || off+modesLen > len(payload) {
		return true
	}
	modes := payload[off : off+modesLen]
	const (
		ttyOpEnd  = 0
		ttyOpEcho = 53
	)
	for i := 0; i < len(modes); {
		op := modes[i]
		if op == ttyOpEnd || op >= 160 {
			break
		}
		if i+5 > len(modes) {
			break
		}
		val := binary.BigEndian.Uint32(modes[i+1 : i+5])
		if op == ttyOpEcho {
			return val != 0
		}
		i += 5
	}
	return true
}

// parseWindowChangeWidth parses the terminal column count from an RFC 4254 window-change payload.
func parseWindowChangeWidth(payload []byte) int {
	if len(payload) < 4 {
		return 0
	}
	cols := int(binary.BigEndian.Uint32(payload[:4]))
	if cols <= 0 {
		return 0
	}
	return cols
}

func inOpenQuotes(runes []rune) bool {
	var q rune
	for _, r := range runes {
		if q != 0 {
			if r == q {
				q = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			q = r
		}
	}
	return q != 0
}
