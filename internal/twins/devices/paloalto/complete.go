package paloalto

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

type panToken struct {
	text  string
	start int
	end   int
}

type panNode struct {
	name       string
	desc       string
	executable bool
	kind       string // "", "set_rule", "delete_rule"
	children   []*panNode
}

var panRuleClauseOrder = []struct {
	key  string
	desc string
}{
	{key: "from", desc: "Source security zone"},
	{key: "to", desc: "Destination security zone"},
	{key: "source", desc: "Source IP/CIDR or address object"},
	{key: "destination", desc: "Destination IP/CIDR or address object"},
	{key: "application", desc: "Application name (e.g. web-browsing, ssl, any)"},
	{key: "service", desc: "Service (application-default or any)"},
	{key: "action", desc: "Policy action (allow, deny, drop)"},
}

func (s *panSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:                  sshserver.CompletionPANOS,
		ImmediateHelpKey:      true,
		SpaceCompletesKeyword: true,
		BellOnAmbiguous:       true,
	}
}

func (s *panSession) Complete(ctx context.Context, line string, cursor int) sshserver.CompletionResult {
	st := s.loadState(ctx)
	return s.evaluatePAN(st, line, cursor)
}

func (s *panSession) Help(ctx context.Context, line string, cursor int) sshserver.HelpResult {
	st := s.loadState(ctx)
	res := s.evaluatePAN(st, line, cursor)
	if res.Notice != "" {
		return sshserver.HelpResult{
			EchoQuestion: false,
			ErrorText:    res.Notice,
		}
	}
	return sshserver.HelpResult{
		Entries:        res.Candidates,
		Compact:        false,
		EchoQuestion:   false,
		Executable:     res.Executable,
		ExecutableHint: res.ExecutableHint,
	}
}

func (s *panSession) loadState(ctx context.Context) DeviceState {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return st
}

func panCommandTree(configMode bool) []*panNode {
	showNode := &panNode{
		name: "show",
		desc: "Show operational state and running policy",
		children: []*panNode{
			{
				name: "interface",
				desc: "Show network interface status",
				children: []*panNode{
					{name: "all", desc: "Display all hardware and logical interfaces", executable: true},
					{name: "management", desc: "Display management interface parameters and counters", executable: true},
				},
			},
			{
				name: "running",
				desc: "Show active running configuration",
				children: []*panNode{
					{name: "security-policy", desc: "Display active running security policy rules", executable: true},
				},
			},
			{
				name: "system",
				desc: "Show system state",
				children: []*panNode{
					{name: "info", desc: "Display hostname, model, version, and serial", executable: true},
				},
			},
		},
	}

	cliSetNode := &panNode{
		name: "cli",
		desc: "Configure CLI session options",
		children: []*panNode{
			{
				name: "pager",
				desc: "Enable or disable CLI output paging",
				children: []*panNode{
					{name: "off", desc: "Disable CLI paging", executable: true},
					{name: "on", desc: "Enable CLI paging", executable: true},
				},
			},
			{
				name: "config-output-format",
				desc: "Set configuration output format",
				children: []*panNode{
					{name: "default", desc: "Curly-brace configuration output", executable: true},
					{name: "set", desc: "PAN-OS set command output", executable: true},
					{name: "xml", desc: "XML configuration output", executable: true},
				},
			},
		},
	}

	if !configMode {
		return []*panNode{
			{name: "configure", desc: "Enter configuration mode", executable: true},
			{name: "exit", desc: "Exit the CLI session", executable: true},
			{name: "help", desc: "Display command reference", executable: true},
			{name: "quit", desc: "Exit the CLI session", executable: true},
			{name: "set", desc: "Set CLI session parameters", children: []*panNode{cliSetNode}},
			showNode,
		}
	}

	configShowNode := &panNode{
		name: "show",
		desc: "Show configuration or operational state",
		children: append([]*panNode{
			{
				name: "global-protect",
				desc: "Show GlobalProtect configuration",
				children: []*panNode{
					{name: "global-protect-gateway", desc: "Display configured GlobalProtect gateways", executable: true},
				},
			},
			{
				name: "network",
				desc: "Show network configuration",
				children: []*panNode{
					{
						name: "ike",
						desc: "Show IKE configuration",
						children: []*panNode{
							{name: "gateway", desc: "Display configured IKE gateways", executable: true},
						},
					},
					{name: "tunnel", desc: "Display configured IPsec tunnels", executable: true},
				},
			},
		}, showNode.children...),
	}

	return []*panNode{
		{name: "commit", desc: "Commit candidate configuration to running", executable: true},
		{
			name: "delete",
			desc: "Delete a configuration element",
			children: []*panNode{
				{
					name: "rulebase",
					desc: "Policy rulebases",
					children: []*panNode{
						{
							name: "security",
							desc: "Security policy rulebase",
							children: []*panNode{
								{
									name: "rules",
									desc: "Security policy rules",
									kind: "delete_rule",
								},
							},
						},
					},
				},
			},
		},
		{name: "exit", desc: "Exit configuration mode", executable: true},
		{name: "help", desc: "Display command reference", executable: true},
		{name: "quit", desc: "Exit configuration mode", executable: true},
		{
			name: "set",
			desc: "Set configuration parameters",
			children: []*panNode{
				cliSetNode,
				{
					name: "rulebase",
					desc: "Policy rulebases",
					children: []*panNode{
						{
							name: "security",
							desc: "Security policy rulebase",
							children: []*panNode{
								{
									name: "rules",
									desc: "Security policy rules",
									kind: "set_rule",
								},
							},
						},
					},
				},
			},
		},
		configShowNode,
	}
}

func (s *panSession) evaluatePAN(st DeviceState, line string, cursor int) sshserver.CompletionResult {
	tokens, trailingSpace, replaceStart, replaceEnd := scanPANTokens(line, cursor)
	tree := panCommandTree(s.configMode)

	var prefixTokens []panToken
	activePrefix := ""
	if trailingSpace || len(tokens) == 0 {
		prefixTokens = tokens
	} else {
		prefixTokens = tokens[:len(tokens)-1]
		activePrefix = tokens[len(tokens)-1].text
	}

	cur := tree
	var parent *panNode

	for i, tok := range prefixTokens {
		if parent != nil && (parent.kind == "set_rule" || parent.kind == "delete_rule") {
			rest := prefixTokens[i:]
			return completePANRuleTail(st, parent.kind, rest, activePrefix, replaceStart, replaceEnd, trailingSpace)
		}

		matched, errMsg := matchUniquePANNode(cur, tok.text)
		if errMsg != "" {
			return sshserver.CompletionResult{
				ReplaceStart:    replaceStart,
				ReplaceEnd:      replaceEnd,
				CaseInsensitive: true,
				Notice:          errMsg,
			}
		}
		parent = matched
		cur = matched.children
	}

	if parent != nil && (parent.kind == "set_rule" || parent.kind == "delete_rule") {
		return completePANRuleTail(st, parent.kind, nil, activePrefix, replaceStart, replaceEnd, trailingSpace)
	}

	cands := make([]sshserver.CompletionCandidate, 0, len(cur))
	low := strings.ToLower(activePrefix)
	for _, n := range cur {
		if strings.HasPrefix(strings.ToLower(n.name), low) {
			cands = append(cands, sshserver.CompletionCandidate{
				Value:        n.name,
				Description:  n.desc,
				AppendSuffix: " ",
				IsKeyword:    true,
			})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].Value < cands[j].Value })

	executable := parent != nil && parent.executable && (trailingSpace || activePrefix == "")
	notice := ""
	if len(cands) == 0 && !executable && activePrefix != "" {
		notice = "Invalid syntax."
	}
	return sshserver.CompletionResult{
		ReplaceStart:    replaceStart,
		ReplaceEnd:      replaceEnd,
		Candidates:      cands,
		CaseInsensitive: true,
		Executable:      executable,
		ExecutableHint:  "<Enter>  Finish input",
		Notice:          notice,
	}
}

func completePANRuleTail(st DeviceState, kind string, rest []panToken, activePrefix string, replaceStart, replaceEnd int, trailingSpace bool) sshserver.CompletionResult {
	low := strings.ToLower(activePrefix)

	// Position 0 after "rules": <rule-name>
	if len(rest) == 0 {
		cands := make([]sshserver.CompletionCandidate, 0, len(st.CandidateRules))
		for _, r := range st.CandidateRules {
			if strings.HasPrefix(strings.ToLower(r.Name), low) {
				cands = append(cands, sshserver.CompletionCandidate{
					Value:        r.Name,
					Description:  fmt.Sprintf("%s -> %s (%s)", r.From, r.To, r.Action),
					AppendSuffix: " ",
					IsKeyword:    false, // Free-form names allowed on set; Space should not rewrite new names
				})
			}
		}
		sort.Slice(cands, func(i, j int) bool { return cands[i].Value < cands[j].Value })
		return sshserver.CompletionResult{
			ReplaceStart:    replaceStart,
			ReplaceEnd:      replaceEnd,
			Candidates:      cands,
			CaseInsensitive: true,
		}
	}

	// delete rulebase security rules <name> is complete after 1 token.
	if kind == "delete_rule" {
		if len(rest) == 1 && trailingSpace {
			return sshserver.CompletionResult{
				ReplaceStart:    replaceStart,
				ReplaceEnd:      replaceEnd,
				CaseInsensitive: true,
				Executable:      true,
				ExecutableHint:  "<Enter>  Finish input",
			}
		}
		return sshserver.CompletionResult{
			ReplaceStart:    replaceStart,
			ReplaceEnd:      replaceEnd,
			CaseInsensitive: true,
			Notice:          "Invalid syntax.",
		}
	}

	// set rulebase security rules <name> [key val]...
	// rest[0] is rule name; rest[1:] are alternating clause keys and values.
	clauses := rest[1:]
	usedKeys := make(map[string]bool)
	for i := 0; i < len(clauses); i += 2 {
		usedKeys[strings.ToLower(clauses[i].text)] = true
	}

	// Even number of clause tokens -> expecting a clause keyword (or Enter).
	if len(clauses)%2 == 0 {
		var cands []sshserver.CompletionCandidate
		for _, cl := range panRuleClauseOrder {
			if usedKeys[cl.key] {
				continue
			}
			if strings.HasPrefix(cl.key, low) {
				cands = append(cands, sshserver.CompletionCandidate{
					Value:        cl.key,
					Description:  cl.desc,
					AppendSuffix: " ",
					IsKeyword:    true,
				})
			}
		}
		executable := trailingSpace || activePrefix == ""
		notice := ""
		if len(cands) == 0 && !executable {
			notice = "Invalid syntax."
		}
		return sshserver.CompletionResult{
			ReplaceStart:    replaceStart,
			ReplaceEnd:      replaceEnd,
			Candidates:      cands,
			CaseInsensitive: true,
			Executable:      executable,
			ExecutableHint:  "<Enter>  Finish input",
			Notice:          notice,
		}
	}

	// Odd number of clause tokens -> expecting value for clauses[len-1].
	clauseKey := strings.ToLower(clauses[len(clauses)-1].text)
	cands := panClauseValueCandidates(st, clauseKey, low)
	return sshserver.CompletionResult{
		ReplaceStart:    replaceStart,
		ReplaceEnd:      replaceEnd,
		Candidates:      cands,
		CaseInsensitive: true,
	}
}

func panClauseValueCandidates(st DeviceState, clauseKey, lowPrefix string) []sshserver.CompletionCandidate {
	type item struct {
		val  string
		desc string
		kw   bool
	}
	var raw []item
	seen := make(map[string]bool)
	add := func(val, desc string, kw bool) {
		if val == "" || seen[strings.ToLower(val)] {
			return
		}
		seen[strings.ToLower(val)] = true
		raw = append(raw, item{val: val, desc: desc, kw: kw})
	}

	switch clauseKey {
	case "from", "to":
		add("any", "Any security zone", false)
		add("trust", "Internal trusted zone", false)
		add("untrust", "External untrusted zone", false)
		add("dmz", "Demilitarized zone", false)
		for _, r := range st.CandidateRules {
			add(r.From, "Configured zone", false)
			add(r.To, "Configured zone", false)
		}
	case "source", "destination":
		add("any", "Any IP address", false)
		names := make([]string, 0, len(st.AddressObjects))
		for k := range st.AddressObjects {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			add(name, "Address object ("+st.AddressObjects[name]+")", false)
		}
	case "application":
		add("any", "Any application", false)
		add("web-browsing", "HTTP web traffic", false)
		add("ssl", "TLS/SSL encrypted traffic", false)
		add("ssh", "Secure Shell traffic", false)
		add("dns", "Domain Name System", false)
		for _, r := range st.CandidateRules {
			add(r.Application, "Configured application", false)
		}
	case "service":
		add("application-default", "Standard ports for selected application", false)
		add("any", "Any TCP/UDP port", false)
		for _, r := range st.CandidateRules {
			add(r.Service, "Configured service", false)
		}
	case "action":
		add("allow", "Permit matching traffic", true)
		add("deny", "Block matching traffic", true)
		add("drop", "Silently discard matching traffic", true)
	}

	out := make([]sshserver.CompletionCandidate, 0, len(raw))
	for _, it := range raw {
		if strings.HasPrefix(strings.ToLower(it.val), lowPrefix) {
			out = append(out, sshserver.CompletionCandidate{
				Value:        it.val,
				Description:  it.desc,
				AppendSuffix: " ",
				IsKeyword:    it.kw,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

func matchUniquePANNode(nodes []*panNode, token string) (*panNode, string) {
	low := strings.ToLower(token)
	var matches []*panNode
	for _, n := range nodes {
		if strings.HasPrefix(strings.ToLower(n.name), low) {
			matches = append(matches, n)
		}
	}
	if len(matches) == 0 {
		return nil, "Invalid syntax."
	}
	if len(matches) == 1 {
		return matches[0], ""
	}
	for _, m := range matches {
		if strings.EqualFold(m.name, token) {
			return m, ""
		}
	}
	return nil, fmt.Sprintf("Ambiguous command: %q", token)
}

func scanPANTokens(line string, cursor int) ([]panToken, bool, int, int) {
	runes := []rune(line)
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(runes) {
		cursor = len(runes)
	}
	prefix := runes[:cursor]
	var spans []panToken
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
		spans = append(spans, panToken{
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
