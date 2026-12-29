package aruba

import (
	"context"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var (
	_ sshserver.InteractiveSessionHandler = (*arubaSession)(nil)
	_ sshserver.HelpSessionHandler        = (*arubaSession)(nil)
	_ sshserver.SingleKeyPromptHandler    = (*arubaSession)(nil)
)

func (s *arubaSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:             sshserver.CompletionCisco,
		ImmediateHelpKey: true,
	}
}

type cmdSpec struct {
	name string
	desc string
}

func (s *arubaSession) candidatesFor(line string) (int, int, []cmdSpec) {
	trailingSpace := strings.HasSuffix(line, " ")
	fields := strings.Fields(line)
	prefix := ""
	replaceStart := len(line)
	if !trailingSpace && len(fields) > 0 {
		prefix = strings.ToLower(fields[len(fields)-1])
		replaceStart = strings.LastIndex(line, fields[len(fields)-1])
	}

	var pool []cmdSpec
	if s.family == FamilyArubaCPPM {
		if len(fields) == 0 || (len(fields) == 1 && !trailingSpace) {
			pool = []cmdSpec{
				{"exit", "Exit ClearPass CLI"},
				{"help", "Display available commands"},
				{"show", "Display system information"},
				{"system", "System management commands"},
			}
		} else if strings.EqualFold(fields[0], "show") && (len(fields) == 1 || (len(fields) == 2 && !trailingSpace)) {
			pool = []cmdSpec{
				{"ip", "Display network interface IP configuration"},
				{"version", "Display Policy Manager software version"},
			}
		}
	} else {
		if len(fields) == 0 || (len(fields) == 1 && !trailingSpace) {
			pool = []cmdSpec{
				{"configure", "Enter configuration mode"},
				{"enable", "Enter privileged mode"},
				{"exit", "Exit current mode"},
				{"show", "Show running system information"},
				{"write", "Save running configuration"},
			}
		} else if strings.EqualFold(fields[0], "show") && (len(fields) == 1 || (len(fields) == 2 && !trailingSpace)) {
			pool = []cmdSpec{
				{"aruba-central", "Show Aruba Central status"},
				{"interfaces", "Show interface summary"},
				{"inventory", "Show hardware inventory"},
				{"lldp", "Show LLDP information"},
				{"running-config", "Show active configuration"},
				{"summary", "Show controller summary"},
				{"system", "Show system status and firmware version"},
				{"version", "Show software version"},
			}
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

func (s *arubaSession) Complete(_ context.Context, line string, cursor int) sshserver.CompletionResult {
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

func (s *arubaSession) Help(_ context.Context, line string, cursor int) sshserver.HelpResult {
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
