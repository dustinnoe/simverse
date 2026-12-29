package arista

import (
	"context"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var (
	_ sshserver.InteractiveSessionHandler = (*eosCLISession)(nil)
	_ sshserver.HelpSessionHandler        = (*eosCLISession)(nil)
)

func (s *eosCLISession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:             sshserver.CompletionCisco,
		ImmediateHelpKey: true,
	}
}

type cmdSpec struct {
	name string
	desc string
}

var eosExecRoots = []cmdSpec{
	{"configure", "Enter configuration mode"},
	{"disable", "Exit privileged EXEC mode"},
	{"enable", "Enter privileged EXEC mode"},
	{"exit", "Exit the CLI"},
	{"show", "Show running system information"},
	{"terminal", "Set terminal line parameters"},
	{"write", "Write running configuration to memory"},
}

var eosShowSubs = []cmdSpec{
	{"hostname", "Display system hostname and FQDN"},
	{"interfaces", "Display interface status and configuration"},
	{"inventory", "Display hardware inventory"},
	{"ip", "Display IP routing and interface information"},
	{"lldp", "Display LLDP neighbor information"},
	{"running-config", "Display current operating configuration"},
	{"version", "Display system hardware and software status"},
	{"vlan", "Display VLAN configuration"},
}

var eosCfgRoots = []cmdSpec{
	{"description", "Interface specific description"},
	{"do", "Run an EXEC command"},
	{"end", "Exit configuration mode"},
	{"exit", "Exit current configuration submode"},
	{"hostname", "Set system network name"},
	{"interface", "Select an interface to configure"},
	{"no", "Negate a command or set its defaults"},
	{"shutdown", "Shutdown the selected interface"},
}

func (s *eosCLISession) candidatesFor(line string) (int, int, []cmdSpec) {
	trailingSpace := strings.HasSuffix(line, " ")
	fields := strings.Fields(line)
	prefix := ""
	replaceStart := len(line)
	if !trailingSpace && len(fields) > 0 {
		prefix = strings.ToLower(fields[len(fields)-1])
		replaceStart = strings.LastIndex(line, fields[len(fields)-1])
	}

	var pool []cmdSpec
	if s.configMode {
		if len(fields) == 0 || (len(fields) == 1 && !trailingSpace) {
			pool = eosCfgRoots
		}
	} else {
		if len(fields) == 0 || (len(fields) == 1 && !trailingSpace) {
			pool = eosExecRoots
		} else if strings.EqualFold(fields[0], "show") && (len(fields) == 1 || (len(fields) == 2 && !trailingSpace)) {
			pool = eosShowSubs
		}
	}

	var matched []cmdSpec
	for _, c := range pool {
		if strings.HasPrefix(strings.ToLower(c.name), prefix) {
			matched = append(matched, c)
		}
	}
	return replaceStart, len(line), matched
}

func (s *eosCLISession) Complete(_ context.Context, line string, cursor int) sshserver.CompletionResult {
	if cursor > len(line) {
		cursor = len(line)
	}
	start, end, matched := s.candidatesFor(line[:cursor])
	cands := make([]sshserver.CompletionCandidate, 0, len(matched))
	for _, m := range matched {
		cands = append(cands, sshserver.CompletionCandidate{
			Value:        m.name,
			Display:      m.name,
			Description:  m.desc,
			AppendSuffix: " ",
			AllowLCP:     true,
			IsKeyword:    true,
		})
	}
	return sshserver.CompletionResult{
		ReplaceStart:    start,
		ReplaceEnd:      end,
		Candidates:      cands,
		CaseInsensitive: true,
	}
}

func (s *eosCLISession) Help(_ context.Context, line string, cursor int) sshserver.HelpResult {
	if cursor > len(line) {
		cursor = len(line)
	}
	_, _, matched := s.candidatesFor(line[:cursor])
	entries := make([]sshserver.CompletionCandidate, 0, len(matched))
	for _, m := range matched {
		entries = append(entries, sshserver.CompletionCandidate{Value: m.name, Display: m.name, Description: m.desc})
	}
	return sshserver.HelpResult{
		Entries:      entries,
		Executable:   len(entries) == 0,
		EchoQuestion: true,
	}
}
