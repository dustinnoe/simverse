package fortinet

import (
	"context"
	"sort"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var (
	_ sshserver.InteractiveSessionHandler = (*fortiSession)(nil)
	_ sshserver.SingleKeyPromptHandler    = (*fortiSession)(nil)
)

type fortiCmdNode struct {
	name       string
	desc       string
	executable bool
	children   []*fortiCmdNode
}

func (s *fortiSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:             sshserver.CompletionCisco,
		ImmediateHelpKey: true,
		BellOnAmbiguous:  true,
	}
}

func (s *fortiSession) commandTree(ctx context.Context) []*fortiCmdNode {
	if s.configPath != "" {
		return []*fortiCmdNode{
			{name: "abort", desc: "Discard changes and exit configuration block", executable: true},
			{name: "edit", desc: "Add or edit a configuration table entry"},
			{name: "end", desc: "Save changes and exit configuration block", executable: true},
			{name: "next", desc: "Save current table entry and return to table level", executable: true},
			{name: "set", desc: "Set a configuration attribute value"},
			{name: "show", desc: "Display current configuration section", executable: true},
		}
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	ifaceNodes := make([]*fortiCmdNode, 0, len(st.Interfaces))
	for _, iface := range st.Interfaces {
		ifaceNodes = append(ifaceNodes, &fortiCmdNode{
			name:       iface.Name,
			desc:       iface.Alias,
			executable: true,
		})
	}

	return []*fortiCmdNode{
		{
			name: "config",
			desc: "Enter a configuration section",
			children: []*fortiCmdNode{
				{name: "firewall", desc: "Firewall configuration", children: []*fortiCmdNode{
					{name: "policy", desc: "Configure firewall policies", executable: true},
				}},
				{name: "router", desc: "Router configuration", children: []*fortiCmdNode{
					{name: "static", desc: "Configure static routes", executable: true},
				}},
				{name: "system", desc: "System configuration", children: []*fortiCmdNode{
					{name: "global", desc: "Configure global system settings", executable: true},
					{name: "interface", desc: "Configure network interfaces", executable: true},
				}},
				{name: "vpn", desc: "VPN configuration", children: []*fortiCmdNode{
					{name: "ssl", desc: "SSL VPN", children: []*fortiCmdNode{
						{name: "settings", desc: "Configure SSL VPN settings", executable: true},
					}},
				}},
			},
		},
		{
			name: "diagnose",
			desc: "Run diagnostic commands",
			children: []*fortiCmdNode{
				{name: "hardware", desc: "Hardware diagnostics", children: []*fortiCmdNode{
					{name: "deviceinfo", desc: "Device info", children: []*fortiCmdNode{
						{name: "nic", desc: "NIC link and MAC diagnostics", executable: true, children: ifaceNodes},
					}},
				}},
				{name: "sys", desc: "System diagnostics", children: []*fortiCmdNode{
					{name: "top", desc: "Running process summary", executable: true},
				}},
			},
		},
		{name: "exit", desc: "Close SSH session", executable: true},
		{
			name: "get",
			desc: "Display operational system and routing status",
			children: []*fortiCmdNode{
				{name: "router", desc: "Routing information", children: []*fortiCmdNode{
					{name: "info", desc: "Routing table information", children: []*fortiCmdNode{
						{name: "routing-table", desc: "Display active routing table", children: []*fortiCmdNode{
							{name: "all", desc: "All routes", executable: true},
							{name: "static", desc: "Static routes", executable: true},
						}},
					}},
				}},
				{name: "system", desc: "System information", children: []*fortiCmdNode{
					{name: "admin", desc: "Administrator accounts", executable: true},
					{name: "arp", desc: "ARP cache entries", executable: true},
					{name: "ha", desc: "High availability status", children: []*fortiCmdNode{
						{name: "status", desc: "HA cluster state", executable: true},
					}},
					{name: "interface", desc: "Display network interface status", executable: true, children: []*fortiCmdNode{
						{name: "physical", desc: "Physical port link status", executable: true},
					}},
					{name: "performance", desc: "System performance statistics", children: []*fortiCmdNode{
						{name: "status", desc: "CPU, memory, session, and uptime summary", executable: true},
					}},
					{name: "status", desc: "Display firmware version, model, serial, and license", executable: true},
				}},
			},
		},
		{
			name:       "show",
			desc:       "Display device configuration",
			executable: true,
			children: []*fortiCmdNode{
				{name: "firewall", desc: "Firewall configuration", children: []*fortiCmdNode{
					{name: "policy", desc: "IPv4 firewall policies", executable: true},
				}},
				{name: "full-configuration", desc: "Display full device configuration", executable: true},
				{name: "router", desc: "Router configuration", children: []*fortiCmdNode{
					{name: "static", desc: "Static route configuration", executable: true},
				}},
				{name: "system", desc: "System configuration", children: []*fortiCmdNode{
					{name: "global", desc: "Global system settings", executable: true},
					{name: "interface", desc: "Interface configuration", executable: true},
				}},
				{name: "vpn", desc: "VPN configuration", children: []*fortiCmdNode{
					{name: "ssl", desc: "SSL VPN settings", children: []*fortiCmdNode{
						{name: "settings", desc: "SSL VPN portal settings", executable: true},
					}},
				}},
			},
		},
	}
}

type fortiTokenSpan struct {
	text  string
	start int
	end   int
}

func scanFortiTokens(line string, cursor int) ([]fortiTokenSpan, bool, int, int) {
	runes := []rune(line)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}
	prefix := runes[:cursor]
	var spans []fortiTokenSpan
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
		spans = append(spans, fortiTokenSpan{text: string(prefix[start:i]), start: start, end: i})
	}
	trailingSpace := len(prefix) > 0 && unicode.IsSpace(prefix[len(prefix)-1])
	if trailingSpace || len(spans) == 0 {
		return spans, trailingSpace, cursor, cursor
	}
	last := spans[len(spans)-1]
	return spans, false, last.start, last.end
}

func walkFortiNodes(root []*fortiCmdNode, tokens []fortiTokenSpan) ([]*fortiCmdNode, *fortiCmdNode, bool) {
	cur := root
	var parent *fortiCmdNode
	for _, tok := range tokens {
		low := strings.ToLower(tok.text)
		var matched *fortiCmdNode
		for _, n := range cur {
			if strings.HasPrefix(strings.ToLower(n.name), low) {
				matched = n
				break
			}
		}
		if matched == nil {
			return nil, nil, false
		}
		parent = matched
		cur = matched.children
	}
	return cur, parent, true
}

func matchFortiCandidates(nodes []*fortiCmdNode, prefix string) []sshserver.CompletionCandidate {
	low := strings.ToLower(prefix)
	var out []sshserver.CompletionCandidate
	for _, n := range nodes {
		if strings.HasPrefix(strings.ToLower(n.name), low) {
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

func (s *fortiSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	if s.awaitingDisclaimer {
		return sshserver.CompletionResult{ReplaceStart: cursor, ReplaceEnd: cursor}
	}
	tokens, trailingSpace, replaceStart, replaceEnd := scanFortiTokens(line, cursor)
	if trailingSpace || len(tokens) == 0 {
		return sshserver.CompletionResult{ReplaceStart: replaceStart, ReplaceEnd: replaceEnd, CaseInsensitive: true}
	}
	nodes, _, ok := walkFortiNodes(s.commandTree(ctx), tokens[:len(tokens)-1])
	if !ok {
		return sshserver.CompletionResult{ReplaceStart: replaceStart, ReplaceEnd: replaceEnd, CaseInsensitive: true}
	}
	active := tokens[len(tokens)-1]
	return sshserver.CompletionResult{
		ReplaceStart:    active.start,
		ReplaceEnd:      active.end,
		Candidates:      matchFortiCandidates(nodes, active.text),
		CaseInsensitive: true,
	}
}

func (s *fortiSession) Help(ctx context.Context, line string, cursor int) sshserver.HelpResult {
	if s.awaitingDisclaimer {
		return sshserver.HelpResult{EchoQuestion: true}
	}
	tokens, trailingSpace, _, _ := scanFortiTokens(line, cursor)
	tree := s.commandTree(ctx)

	if trailingSpace || len(tokens) == 0 {
		nodes, parent, ok := walkFortiNodes(tree, tokens)
		if !ok {
			return sshserver.HelpResult{EchoQuestion: true, ErrorText: "Command fail. Return code -61"}
		}
		return sshserver.HelpResult{
			EchoQuestion:   true,
			Entries:        matchFortiCandidates(nodes, ""),
			Executable:     parent != nil && parent.executable,
			ExecutableHint: "<cr>",
		}
	}
	nodes, _, ok := walkFortiNodes(tree, tokens[:len(tokens)-1])
	if !ok {
		return sshserver.HelpResult{EchoQuestion: true, ErrorText: "Command fail. Return code -61"}
	}
	entries := matchFortiCandidates(nodes, tokens[len(tokens)-1].text)
	if len(entries) == 0 {
		return sshserver.HelpResult{EchoQuestion: true, ErrorText: "Command fail. Return code -61"}
	}
	return sshserver.HelpResult{EchoQuestion: true, Entries: entries, Compact: true}
}
