package cisco_ios

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

type iosMode int

const (
	iosModeUserExec iosMode = iota
	iosModePrivExec
	iosModeConfig
	iosModeConfigIf
)

type iosCmdNode struct {
	name       string
	desc       string
	executable bool
	freeform   bool // accepts arbitrary remainder of line
	argHint    string
	argDesc    string
	dynamic    string // "interface"
	children   []*iosCmdNode
}

type tokenSpan struct {
	text  string
	start int // rune offset
	end   int // rune offset
}

func (s *iosSession) mode() iosMode {
	if s.curIface != "" {
		return iosModeConfigIf
	}
	if s.configMode {
		return iosModeConfig
	}
	if s.privileged {
		return iosModePrivExec
	}
	return iosModeUserExec
}

func (s *iosSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:             sshserver.CompletionCisco,
		ImmediateHelpKey: true,
		BellOnAmbiguous:  true,
	}
}

func (s *iosSession) HandleControlKey(_ context.Context, key byte, _ string) (bool, string, bool) {
	if key != 0x1a { // Ctrl+Z
		return false, "", false
	}
	if s.curIface != "" || s.configMode {
		s.curIface = ""
		s.configMode = false
		return true, "%SYS-5-CONFIG_I: Configured from console by console", true
	}
	return true, "", true
}

func iosCommandTree(mode iosMode) []*iosCmdNode {
	showIPNode := &iosCmdNode{
		name: "ip",
		desc: "IP information",
		children: []*iosCmdNode{
			{
				name: "interface",
				desc: "IP interface status and configuration",
				children: []*iosCmdNode{
					{name: "brief", desc: "Brief summary of IP status and configuration", executable: true},
				},
			},
		},
	}

	ifaceNode := &iosCmdNode{
		name: "interface",
		desc: "Select an interface to configure",
		children: []*iosCmdNode{
			{
				name:       "<interface>",
				desc:       "Interface name (e.g., GigabitEthernet1/0/1)",
				dynamic:    "interface",
				executable: true,
			},
		},
	}

	switch mode {
	case iosModeUserExec:
		return []*iosCmdNode{
			{name: "enable", desc: "Turn on privileged commands", executable: true},
			{name: "exit", desc: "Exit from the EXEC", executable: true},
			{name: "quit", desc: "Exit from the EXEC", executable: true},
			{
				name: "show",
				desc: "Show running system information",
				children: []*iosCmdNode{
					{name: "inventory", desc: "Show the physical inventory", executable: true},
					showIPNode,
					{name: "privilege", desc: "Show current privilege level", executable: true},
					{
						name:       "version",
						desc:       "System hardware and software status",
						executable: true,
						children: []*iosCmdNode{
							{name: "brief", desc: "Brief version summary", executable: true},
						},
					},
				},
			},
			{
				name: "terminal",
				desc: "Set terminal line parameters",
				children: []*iosCmdNode{
					{name: "length", desc: "Set number of lines on a screen", freeform: true, argHint: "<0-512>", argDesc: "Number of lines"},
					{name: "pager", desc: "Control page length for pagination", freeform: true, argHint: "<0-512>", argDesc: "Pager lines"},
					{name: "width", desc: "Set width of the display terminal", freeform: true, argHint: "<0-512>", argDesc: "Terminal width"},
				},
			},
		}

	case iosModePrivExec:
		return []*iosCmdNode{
			{
				name: "configure",
				desc: "Enter configuration mode",
				children: []*iosCmdNode{
					{name: "terminal", desc: "Configure from the terminal", executable: true},
				},
			},
			{name: "disable", desc: "Turn off privileged commands", executable: true},
			{name: "exit", desc: "Exit from the EXEC", executable: true},
			{name: "quit", desc: "Exit from the EXEC", executable: true},
			{
				name: "show",
				desc: "Show running system information",
				children: []*iosCmdNode{
					{name: "access-lists", desc: "List access lists", executable: true},
					{name: "curpriv", desc: "Show current privilege level", executable: true},
					{name: "hardware", desc: "Hardware status and configuration", executable: true},
					{
						name: "idprom",
						desc: "Show IDPROM information",
						children: []*iosCmdNode{
							{name: "backplane", desc: "Backplane IDPROM", executable: true},
							{name: "chassis", desc: "Chassis IDPROM", executable: true},
						},
					},
					{
						name: "install",
						desc: "Show software install state",
						children: []*iosCmdNode{
							{name: "active", desc: "Show active packages", executable: true},
						},
					},
					{name: "interface", desc: "Interface status and configuration", executable: true},
					{name: "inventory", desc: "Show the physical inventory", executable: true},
					showIPNode,
					{name: "platform", desc: "Display platform information", executable: true},
					{name: "privilege", desc: "Show current privilege level", executable: true},
					{
						name:       "running-config",
						desc:       "Current operating configuration",
						executable: true,
						children: []*iosCmdNode{
							{name: "all", desc: "Configuration with defaults", executable: true},
						},
					},
					{
						name: "software",
						desc: "Show software information",
						children: []*iosCmdNode{
							{
								name: "authenticity",
								desc: "Software authenticity",
								children: []*iosCmdNode{
									{name: "running", desc: "Running image authenticity", executable: true},
								},
							},
							{name: "version", desc: "Software version", executable: true},
						},
					},
					{
						name:       "version",
						desc:       "System hardware and software status",
						executable: true,
						children: []*iosCmdNode{
							{name: "brief", desc: "Brief version summary", executable: true},
						},
					},
				},
			},
			{
				name: "terminal",
				desc: "Set terminal line parameters",
				children: []*iosCmdNode{
					{name: "length", desc: "Set number of lines on a screen", freeform: true, argHint: "<0-512>", argDesc: "Number of lines"},
					{name: "pager", desc: "Control page length for pagination", freeform: true, argHint: "<0-512>", argDesc: "Pager lines"},
					{name: "width", desc: "Set width of the display terminal", freeform: true, argHint: "<0-512>", argDesc: "Terminal width"},
				},
			},
			{
				name: "write",
				desc: "Write running configuration to memory",
				children: []*iosCmdNode{
					{name: "memory", desc: "Write to NV memory", executable: true},
				},
			},
		}

	case iosModeConfig:
		return []*iosCmdNode{
			{
				name:     "deny",
				desc:     "Specify packets to reject",
				freeform: true,
				argHint:  "LINE",
				argDesc:  "ACL rule entry (e.g., ip 198.51.100.0 0.0.0.255 any)",
			},
			{name: "end", desc: "Exit from configure mode", executable: true},
			{name: "exit", desc: "Exit from configure mode", executable: true},
			ifaceNode,
			{
				name:     "permit",
				desc:     "Specify packets to forward",
				freeform: true,
				argHint:  "LINE",
				argDesc:  "ACL rule entry (e.g., ip 10.10.0.0 0.0.255.255 any)",
			},
			{name: "quit", desc: "Exit from configure mode", executable: true},
		}

	case iosModeConfigIf:
		return []*iosCmdNode{
			{
				name:     "description",
				desc:     "Interface specific description",
				freeform: true,
				argHint:  "LINE",
				argDesc:  "Up to 200 characters describing this interface",
			},
			{name: "end", desc: "Exit from configure mode", executable: true},
			{name: "exit", desc: "Exit from interface configuration mode", executable: true},
			ifaceNode,
			{
				name: "no",
				desc: "Negate a command or set its defaults",
				children: []*iosCmdNode{
					{name: "shutdown", desc: "Enable the selected interface", executable: true},
				},
			},
			{name: "quit", desc: "Exit from interface configuration mode", executable: true},
			{name: "shutdown", desc: "Shutdown the selected interface", executable: true},
		}
	}
	return nil
}

func (s *iosSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	tokens, trailingSpace, replaceStart, replaceEnd := scanTokensBeforeCursor(line, cursor)
	if trailingSpace {
		// In Cisco IOS, pressing Tab after a space does not list options (use '?').
		return sshserver.CompletionResult{
			ReplaceStart:    replaceStart,
			ReplaceEnd:      replaceEnd,
			CaseInsensitive: true,
		}
	}
	if len(tokens) == 0 {
		return sshserver.CompletionResult{
			ReplaceStart:    replaceStart,
			ReplaceEnd:      replaceEnd,
			CaseInsensitive: true,
		}
	}

	prefixTokens := tokens[:len(tokens)-1]
	active := tokens[len(tokens)-1]
	nodes, parent, errMsg := walkIOSNodes(iosCommandTree(s.mode()), prefixTokens, s.loadInterfaces(ctx))
	if errMsg != "" {
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			CaseInsensitive: true,
		}
	}
	if parent != nil && parent.freeform {
		return sshserver.CompletionResult{
			ReplaceStart:    active.start,
			ReplaceEnd:      active.end,
			CaseInsensitive: true,
		}
	}

	cands := matchIOSCandidates(nodes, active.text, s.loadInterfaces(ctx))
	return sshserver.CompletionResult{
		ReplaceStart:    active.start,
		ReplaceEnd:      active.end,
		Candidates:      cands,
		CaseInsensitive: true,
	}
}

func (s *iosSession) Help(ctx context.Context, line string, cursor int) sshserver.HelpResult {
	tokens, trailingSpace, _, _ := scanTokensBeforeCursor(line, cursor)
	ifaces := s.loadInterfaces(ctx)
	tree := iosCommandTree(s.mode())

	if trailingSpace || len(tokens) == 0 {
		nodes, parent, errMsg := walkIOSNodes(tree, tokens, ifaces)
		if errMsg != "" {
			return sshserver.HelpResult{
				EchoQuestion: true,
				ErrorText:    errMsg,
			}
		}
		if parent != nil && parent.freeform {
			return sshserver.HelpResult{
				EchoQuestion: true,
				Entries: []sshserver.CompletionCandidate{
					{Value: parent.argHint, Description: parent.argDesc},
				},
				Executable:     len(tokens) > 1,
				ExecutableHint: "<cr>",
			}
		}
		entries := matchIOSCandidates(nodes, "", ifaces)
		executable := parent != nil && parent.executable
		if len(entries) == 0 && !executable {
			return sshserver.HelpResult{
				EchoQuestion: true,
				ErrorText:    "% Unrecognized command",
			}
		}
		return sshserver.HelpResult{
			EchoQuestion:   true,
			Entries:        entries,
			Compact:        false,
			Executable:     executable,
			ExecutableHint: "<cr>",
		}
	}

	// Word help: cursor is directly after a partial token (e.g. "sh?").
	prefixTokens := tokens[:len(tokens)-1]
	active := tokens[len(tokens)-1]
	nodes, parent, errMsg := walkIOSNodes(tree, prefixTokens, ifaces)
	if errMsg != "" {
		return sshserver.HelpResult{
			EchoQuestion: true,
			ErrorText:    errMsg,
		}
	}
	if parent != nil && parent.freeform {
		return sshserver.HelpResult{
			EchoQuestion: true,
			Entries: []sshserver.CompletionCandidate{
				{Value: parent.argHint, Description: parent.argDesc},
			},
			Compact: false,
		}
	}

	entries := matchIOSCandidates(nodes, active.text, ifaces)
	if len(entries) == 0 {
		return sshserver.HelpResult{
			EchoQuestion: true,
			ErrorText:    "% Unrecognized command",
		}
	}
	return sshserver.HelpResult{
		EchoQuestion: true,
		Entries:      entries,
		Compact:      true,
	}
}

func (s *iosSession) loadInterfaces(ctx context.Context) []Interface {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return st.Interfaces
}

func walkIOSNodes(root []*iosCmdNode, tokens []tokenSpan, ifaces []Interface) ([]*iosCmdNode, *iosCmdNode, string) {
	cur := root
	var parent *iosCmdNode
	for _, tok := range tokens {
		if parent != nil && parent.freeform {
			return nil, parent, ""
		}
		var matches []*iosCmdNode
		for _, n := range cur {
			if n.dynamic == "interface" {
				if len(matchInterfaces(ifaces, tok.text)) > 0 {
					matches = append(matches, n)
				}
				continue
			}
			if strings.HasPrefix(strings.ToLower(n.name), strings.ToLower(tok.text)) {
				matches = append(matches, n)
			}
		}
		if len(matches) == 0 {
			return nil, nil, "% Unrecognized command"
		}
		if len(matches) > 1 {
			// Check exact match before declaring ambiguity.
			var exact *iosCmdNode
			for _, m := range matches {
				if strings.EqualFold(m.name, tok.text) {
					exact = m
					break
				}
			}
			if exact == nil {
				return nil, nil, fmt.Sprintf("%% Ambiguous command: %q", tok.text)
			}
			matches = []*iosCmdNode{exact}
		}
		parent = matches[0]
		cur = parent.children
	}
	return cur, parent, ""
}

func matchIOSCandidates(nodes []*iosCmdNode, prefix string, ifaces []Interface) []sshserver.CompletionCandidate {
	var out []sshserver.CompletionCandidate
	lowPrefix := strings.ToLower(prefix)
	for _, n := range nodes {
		if n.dynamic == "interface" {
			for _, iface := range matchInterfaces(ifaces, prefix) {
				status := "administratively down"
				if iface.AdminUp {
					status = "up"
				}
				desc := fmt.Sprintf("%s (%s)", iface.IPAddress, status)
				if iface.Description != "" {
					desc = fmt.Sprintf("%s (%s, %s)", iface.Description, iface.IPAddress, status)
				}
				out = append(out, sshserver.CompletionCandidate{
					Value:        iface.Name,
					Description:  desc,
					AppendSuffix: " ",
					AllowLCP:     true,
				})
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(n.name), lowPrefix) {
			out = append(out, sshserver.CompletionCandidate{
				Value:        n.name,
				Description:  n.desc,
				AppendSuffix: " ",
				IsKeyword:    true,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value)
	})
	return out
}

// matchInterfaces matches either a direct case-insensitive prefix ("gigabitethernet1/0/")
// or Cisco-style interface shorthand ("gi1/0/2" -> "GigabitEthernet1/0/2").
func matchInterfaces(ifaces []Interface, prefix string) []Interface {
	low := strings.ToLower(prefix)
	if low == "" {
		return ifaces
	}
	var out []Interface
	for _, iface := range ifaces {
		nameLow := strings.ToLower(iface.Name)
		if strings.HasPrefix(nameLow, low) || matchCiscoIfaceShorthand(nameLow, low) {
			out = append(out, iface)
		}
	}
	return out
}

func matchCiscoIfaceShorthand(fullLower, typedLower string) bool {
	// Split into leading alphabetic type and trailing numeric/slash port spec.
	fAlpha, fRest := splitAlphaPrefix(fullLower)
	tAlpha, tRest := splitAlphaPrefix(typedLower)
	if tAlpha == "" || tRest == "" {
		return false
	}
	return strings.HasPrefix(fAlpha, tAlpha) && strings.HasPrefix(fRest, tRest)
}

func splitAlphaPrefix(s string) (string, string) {
	i := 0
	for i < len(s) && unicode.IsLetter(rune(s[i])) {
		i++
	}
	return s[:i], s[i:]
}

func scanTokensBeforeCursor(line string, cursor int) ([]tokenSpan, bool, int, int) {
	runes := []rune(line)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}
	prefix := runes[:cursor]
	var spans []tokenSpan
	i := 0
	for i < len(prefix) {
		for i < len(prefix) && unicode.IsSpace(prefix[i]) {
			i++
		}
		if i >= len(prefix) {
			break
		}
		start := i
		for i < len(prefix) && !unicode.IsSpace(prefix[i]) {
			i++
		}
		spans = append(spans, tokenSpan{
			text:  string(prefix[start:i]),
			start: start,
			end:   i,
		})
	}
	trailingSpace := len(prefix) > 0 && unicode.IsSpace(prefix[len(prefix)-1])
	if trailingSpace || len(spans) == 0 {
		return spans, trailingSpace, cursor, cursor
	}
	last := spans[len(spans)-1]
	return spans, false, last.start, last.end
}

// resolveIOSCommand expands unambiguous Cisco IOS keyword abbreviations (e.g.
// "sh ip int br" -> "show ip interface brief", "int gi1/0/2" -> "interface GigabitEthernet1/0/2")
// against the current mode's command tree.
func (s *iosSession) resolveIOSCommand(ctx context.Context, line string) (string, string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", ""
	}
	ifaces := s.loadInterfaces(ctx)
	tokens, _, _, _ := scanTokensBeforeCursor(trimmed, len([]rune(trimmed)))
	if len(tokens) == 0 {
		return trimmed, ""
	}

	// Preserve classic Cisco shortcut "wr" -> "write memory".
	if len(tokens) == 1 && strings.EqualFold(tokens[0].text, "wr") {
		return "write memory", ""
	}

	cur := iosCommandTree(s.mode())
	var parent *iosCmdNode
	resolved := make([]string, 0, len(tokens))

	for idx, tok := range tokens {
		if parent != nil && parent.freeform {
			// Preserve original remainder verbatim (including spacing).
			rest := strings.TrimSpace(string([]rune(trimmed)[tok.start:]))
			resolved = append(resolved, rest)
			return strings.Join(resolved, " "), ""
		}

		var matches []*iosCmdNode
		for _, n := range cur {
			if n.dynamic == "interface" {
				matches = append(matches, n)
				continue
			}
			if strings.HasPrefix(strings.ToLower(n.name), strings.ToLower(tok.text)) {
				matches = append(matches, n)
			}
		}

		if len(matches) == 0 {
			// Fall back to original text so cross-mode legacy commands still work in Exec.
			return trimmed, ""
		}
		if len(matches) > 1 {
			var exact *iosCmdNode
			for _, m := range matches {
				if strings.EqualFold(m.name, tok.text) {
					exact = m
					break
				}
			}
			if exact == nil {
				return "", fmt.Sprintf("%% Ambiguous command: %q", trimmed)
			}
			matches = []*iosCmdNode{exact}
		}

		chosen := matches[0]
		if chosen.dynamic == "interface" {
			ifaceMatches := matchInterfaces(ifaces, tok.text)
			if len(ifaceMatches) == 1 {
				resolved = append(resolved, ifaceMatches[0].Name)
			} else {
				// Keep raw interface name if unknown or ambiguous (Exec reports not found or accepts new name).
				resolved = append(resolved, tok.text)
			}
		} else {
			resolved = append(resolved, chosen.name)
		}
		parent = chosen
		cur = chosen.children
		_ = idx
	}
	return strings.Join(resolved, " "), ""
}
