package f5_bigip

import (
	"context"
	"sort"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

type tmshCmdNode struct {
	name       string
	desc       string
	executable bool
	dynamic    string // "virtual" | "pool" | "module"
	children   []*tmshCmdNode
}

func (s *tmosSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:             sshserver.CompletionCisco,
		ImmediateHelpKey: true,
		BellOnAmbiguous:  true,
	}
}

func tmshCommandTree() []*tmshCmdNode {
	return []*tmshCmdNode{
		{name: "bash", desc: "Enter the Advanced Shell (bash)", executable: true},
		{name: "exit", desc: "Exit the current shell", executable: true},
		{
			name: "list",
			desc: "Display configuration items",
			children: []*tmshCmdNode{
				{
					name: "ltm",
					desc: "Local Traffic Manager configuration",
					children: []*tmshCmdNode{
						{name: "pool", desc: "List LTM pools", executable: true},
						{name: "virtual", desc: "List LTM virtual servers", executable: true},
					},
				},
				{
					name: "net",
					desc: "Network configuration",
					children: []*tmshCmdNode{
						{name: "self", desc: "List self IP addresses", executable: true},
					},
				},
				{
					name: "sys",
					desc: "System configuration",
					children: []*tmshCmdNode{
						{name: "provision", desc: "List provisioned TMOS modules", executable: true},
					},
				},
			},
		},
		{
			name: "modify",
			desc: "Update configuration items",
			children: []*tmshCmdNode{
				{
					name: "ltm",
					desc: "Modify Local Traffic Manager objects",
					children: []*tmshCmdNode{
						{
							name: "virtual",
							desc: "Modify a virtual server",
							children: []*tmshCmdNode{
								{
									name:    "<virtual>",
									desc:    "Virtual server name",
									dynamic: "virtual",
									children: []*tmshCmdNode{
										{name: "disabled", desc: "Disable virtual server", executable: true},
										{name: "enabled", desc: "Enable virtual server", executable: true},
									},
								},
							},
						},
					},
				},
				{
					name: "sys",
					desc: "Modify system configuration",
					children: []*tmshCmdNode{
						{
							name: "provision",
							desc: "Modify module provisioning",
							children: []*tmshCmdNode{
								{
									name:    "<module>",
									desc:    "TMOS module name",
									dynamic: "module",
									children: []*tmshCmdNode{
										{
											name: "level",
											desc: "Provisioning level",
											children: []*tmshCmdNode{
												{name: "dedicated", desc: "Dedicated resources", executable: true},
												{name: "minimum", desc: "Minimum resources", executable: true},
												{name: "nominal", desc: "Nominal resources", executable: true},
												{name: "none", desc: "Disable module", executable: true},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{name: "quit", desc: "Exit tmsh", executable: true},
		{
			name: "save",
			desc: "Save running configuration",
			children: []*tmshCmdNode{
				{
					name: "sys",
					desc: "System configuration",
					children: []*tmshCmdNode{
						{name: "config", desc: "Save running configuration to disk", executable: true},
					},
				},
			},
		},
		{
			name: "show",
			desc: "Display runtime status and statistics",
			children: []*tmshCmdNode{
				{
					name: "ltm",
					desc: "Local Traffic Manager statistics",
					children: []*tmshCmdNode{
						{name: "pool", desc: "Show LTM pool status", executable: true},
						{name: "virtual", desc: "Show LTM virtual server status", executable: true},
					},
				},
				{
					name: "net",
					desc: "Network statistics",
					children: []*tmshCmdNode{
						{name: "interface", desc: "Show switchport interfaces", executable: true},
					},
				},
				{
					name: "sys",
					desc: "System status",
					children: []*tmshCmdNode{
						{name: "clock", desc: "Show system clock", executable: true},
						{name: "failover", desc: "Show HA failover state", executable: true},
						{name: "hardware", desc: "Show platform hardware details", executable: true},
						{name: "version", desc: "Show TMOS software version", executable: true},
					},
				},
			},
		},
	}
}

type tokenSpan struct {
	text  string
	start int
	end   int
}

func scanTokens(line string, cursor int) ([]tokenSpan, bool, int, int) {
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
		spans = append(spans, tokenSpan{text: string(prefix[start:i]), start: start, end: i})
	}
	trailingSpace := len(prefix) > 0 && unicode.IsSpace(prefix[len(prefix)-1])
	if trailingSpace || len(spans) == 0 {
		return spans, trailingSpace, cursor, cursor
	}
	last := spans[len(spans)-1]
	return spans, false, last.start, last.end
}

func (s *tmosSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	if s.bashMode {
		return sshserver.CompletionResult{ReplaceStart: cursor, ReplaceEnd: cursor}
	}
	tokens, trailingSpace, replaceStart, replaceEnd := scanTokens(line, cursor)
	if trailingSpace || len(tokens) == 0 {
		return sshserver.CompletionResult{ReplaceStart: replaceStart, ReplaceEnd: replaceEnd, CaseInsensitive: true}
	}
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	nodes, _, ok := walkTMSHNodes(tmshCommandTree(), tokens[:len(tokens)-1], st)
	if !ok {
		return sshserver.CompletionResult{ReplaceStart: replaceStart, ReplaceEnd: replaceEnd, CaseInsensitive: true}
	}
	active := tokens[len(tokens)-1]
	return sshserver.CompletionResult{
		ReplaceStart:    active.start,
		ReplaceEnd:      active.end,
		Candidates:      matchTMSHCandidates(nodes, active.text, st),
		CaseInsensitive: true,
	}
}

func (s *tmosSession) Help(ctx context.Context, line string, cursor int) sshserver.HelpResult {
	if s.bashMode {
		return sshserver.HelpResult{EchoQuestion: true}
	}
	tokens, trailingSpace, _, _ := scanTokens(line, cursor)
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	if trailingSpace || len(tokens) == 0 {
		nodes, parent, ok := walkTMSHNodes(tmshCommandTree(), tokens, st)
		if !ok {
			return sshserver.HelpResult{EchoQuestion: true, ErrorText: "Syntax Error: unrecognized command"}
		}
		return sshserver.HelpResult{
			EchoQuestion:   true,
			Entries:        matchTMSHCandidates(nodes, "", st),
			Executable:     parent != nil && parent.executable,
			ExecutableHint: "<cr>",
		}
	}
	nodes, _, ok := walkTMSHNodes(tmshCommandTree(), tokens[:len(tokens)-1], st)
	if !ok {
		return sshserver.HelpResult{EchoQuestion: true, ErrorText: "Syntax Error: unrecognized command"}
	}
	entries := matchTMSHCandidates(nodes, tokens[len(tokens)-1].text, st)
	if len(entries) == 0 {
		return sshserver.HelpResult{EchoQuestion: true, ErrorText: "Syntax Error: unrecognized command"}
	}
	return sshserver.HelpResult{EchoQuestion: true, Entries: entries, Compact: true}
}

func walkTMSHNodes(root []*tmshCmdNode, tokens []tokenSpan, st DeviceState) ([]*tmshCmdNode, *tmshCmdNode, bool) {
	cur := root
	var parent *tmshCmdNode
	for _, tok := range tokens {
		clean := strings.TrimPrefix(strings.ToLower(tok.text), "/")
		var matched *tmshCmdNode
		for _, n := range cur {
			if n.dynamic != "" {
				matched = n
				break
			}
			if strings.HasPrefix(strings.ToLower(n.name), clean) {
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

func matchTMSHCandidates(nodes []*tmshCmdNode, prefix string, st DeviceState) []sshserver.CompletionCandidate {
	low := strings.TrimPrefix(strings.ToLower(prefix), "/")
	var out []sshserver.CompletionCandidate
	for _, n := range nodes {
		switch n.dynamic {
		case "virtual":
			for _, vs := range st.VirtualServers {
				if strings.HasPrefix(strings.ToLower(vs.Name), low) {
					out = append(out, sshserver.CompletionCandidate{Value: vs.Name, Description: vs.Destination, AppendSuffix: " ", AllowLCP: true})
				}
			}
		case "module":
			for _, m := range sortedModuleNames(st.Modules) {
				if strings.HasPrefix(strings.ToLower(m), low) {
					out = append(out, sshserver.CompletionCandidate{Value: m, Description: "level " + st.Modules[m], AppendSuffix: " ", AllowLCP: true})
				}
			}
		default:
			if strings.HasPrefix(strings.ToLower(n.name), low) {
				out = append(out, sshserver.CompletionCandidate{Value: n.name, Description: n.desc, AppendSuffix: " ", IsKeyword: true})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Value) < strings.ToLower(out[j].Value)
	})
	return out
}
