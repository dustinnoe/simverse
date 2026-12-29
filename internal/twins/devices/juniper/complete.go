package juniper

import (
	"context"
	"strings"

	"github.com/dustinnoe/simverse/internal/sshserver"
)

var (
	_ sshserver.InteractiveSessionHandler = (*junosSession)(nil)
	_ sshserver.HelpSessionHandler        = (*junosSession)(nil)
)

func (s *junosSession) InteractiveProfile() sshserver.InteractiveProfile {
	return sshserver.InteractiveProfile{
		Mode:             sshserver.CompletionCisco,
		ImmediateHelpKey: true,
	}
}

type cmdSpec struct {
	name string
	desc string
}

var junosOpRoots = []cmdSpec{
	{"configure", "Manipulate software configuration information"},
	{"exit", "Exit this level"},
	{"help", "Provide help information"},
	{"quit", "Exit this level"},
	{"set", "Set CLI properties"},
	{"show", "Show system information"},
}

var junosShowSubs = []cmdSpec{
	{"chassis", "Show chassis information"},
	{"configuration", "Show current configuration"},
	{"interfaces", "Show interface information"},
	{"route", "Show routing table information"},
	{"security", "Show security information"},
	{"snmp", "Show SNMP information"},
	{"system", "Show system information"},
	{"version", "Show software process revision levels"},
}

var junosCfgRoots = []cmdSpec{
	{"commit", "Commit current set of changes"},
	{"edit", "Edit a sub-element"},
	{"exit", "Exit from this level"},
	{"run", "Run an operational-mode command"},
	{"set", "Set a parameter"},
	{"show", "Show a parameter"},
	{"top", "Exit to top level of configuration"},
}

func (s *junosSession) candidatesFor(line string) (int, int, []cmdSpec) {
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
			pool = junosCfgRoots
		}
	} else {
		if len(fields) == 0 || (len(fields) == 1 && !trailingSpace) {
			pool = junosOpRoots
		} else if strings.EqualFold(fields[0], "show") && (len(fields) == 1 || (len(fields) == 2 && !trailingSpace)) {
			pool = junosShowSubs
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

func (s *junosSession) Complete(_ context.Context, line string, cursor int) sshserver.CompletionResult {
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

func (s *junosSession) Help(_ context.Context, line string, cursor int) sshserver.HelpResult {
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
