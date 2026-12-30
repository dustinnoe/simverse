package siem

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

// splTerm represents a single predicate in an SPL search expression.
type splTerm struct {
	field   string // empty means free-text match
	value   string
	negated bool
}

// splClause is a conjunction (AND) of terms; a query's search stage is a disjunction (OR) of clauses.
type splQuery struct {
	clauses [][]splTerm
	pipes   []string
}

func parseSPL(raw string) splQuery {
	segments := splitPipes(raw)
	if len(segments) == 0 {
		return splQuery{}
	}
	searchPart := strings.TrimSpace(segments[0])
	// Strip optional leading Splunk "search" command keyword.
	if len(searchPart) >= 6 && strings.EqualFold(searchPart[:6], "search") {
		if len(searchPart) == 6 {
			searchPart = ""
		} else if searchPart[6] == ' ' || searchPart[6] == '\t' {
			searchPart = strings.TrimSpace(searchPart[6:])
		}
	}

	tokens := tokenizeSPL(searchPart)
	var clauses [][]splTerm
	var current []splTerm
	negNext := false

	for _, tok := range tokens {
		upper := strings.ToUpper(tok.raw)
		if !tok.quoted {
			if upper == "AND" {
				continue
			}
			if upper == "OR" {
				if len(current) > 0 {
					clauses = append(clauses, current)
					current = nil
				}
				negNext = false
				continue
			}
			if upper == "NOT" {
				negNext = !negNext
				continue
			}
			if tok.raw == "*" {
				negNext = false
				continue
			}
		}

		term := parseSPLTerm(tok, negNext)
		negNext = false
		current = append(current, term)
	}
	if len(current) > 0 {
		clauses = append(clauses, current)
	}

	var pipes []string
	for i := 1; i < len(segments); i++ {
		if p := strings.TrimSpace(segments[i]); p != "" {
			pipes = append(pipes, p)
		}
	}
	return splQuery{
		clauses: clauses,
		pipes:   pipes,
	}
}

type splToken struct {
	raw    string
	quoted bool
}

func splitPipes(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := rune(0)
	escaped := false
	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && inQuote != 0 {
			cur.WriteRune(r)
			escaped = true
			continue
		}
		if inQuote != 0 {
			if r == inQuote {
				inQuote = 0
			}
			cur.WriteRune(r)
			continue
		}
		if r == '"' || r == '\'' {
			inQuote = r
			cur.WriteRune(r)
			continue
		}
		if r == '|' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	parts = append(parts, cur.String())
	return parts
}

func tokenizeSPL(s string) []splToken {
	var out []splToken
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '(' || s[i] == ')') {
			i++
		}
		if i >= n {
			break
		}

		// Quoted phrase token (free-text)
		if s[i] == '"' || s[i] == '\'' {
			q := s[i]
			i++
			var b strings.Builder
			for i < n && s[i] != q {
				if s[i] == '\\' && i+1 < n {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			if i < n && s[i] == q {
				i++
			}
			out = append(out, splToken{raw: b.String(), quoted: true})
			continue
		}

		// Unquoted token, possibly containing field="quoted value"
		var b strings.Builder
		for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' && s[i] != '(' && s[i] != ')' {
			if s[i] == '"' || s[i] == '\'' {
				q := s[i]
				b.WriteByte(q)
				i++
				for i < n && s[i] != q {
					if s[i] == '\\' && i+1 < n {
						b.WriteByte(s[i])
						i++
					}
					b.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == q {
					b.WriteByte(q)
					i++
				}
				continue
			}
			b.WriteByte(s[i])
			i++
		}
		if tok := b.String(); tok != "" {
			out = append(out, splToken{raw: tok, quoted: false})
		}
	}
	return out
}

func parseSPLTerm(tok splToken, neg bool) splTerm {
	if tok.quoted {
		return splTerm{value: tok.raw, negated: neg}
	}
	raw := tok.raw
	if idx := strings.Index(raw, "!="); idx > 0 {
		field := strings.ToLower(strings.TrimSpace(raw[:idx]))
		val := stripQuotes(strings.TrimSpace(raw[idx+2:]))
		return splTerm{field: field, value: val, negated: !neg}
	}
	if idx := strings.Index(raw, "="); idx > 0 {
		field := strings.ToLower(strings.TrimSpace(raw[:idx]))
		val := stripQuotes(strings.TrimSpace(raw[idx+1:]))
		return splTerm{field: field, value: val, negated: neg}
	}
	return splTerm{value: stripQuotes(raw), negated: neg}
}

func stripQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// matchEvent evaluates whether ev satisfies the search stage of q.
func (q splQuery) matchEvent(ev Event) bool {
	if len(q.clauses) == 0 {
		return true
	}
	for _, clause := range q.clauses {
		matchedAll := true
		for _, term := range clause {
			m := evalTerm(ev, term)
			if term.negated {
				m = !m
			}
			if !m {
				matchedAll = false
				break
			}
		}
		if matchedAll {
			return true
		}
	}
	return false
}

func evalTerm(ev Event, term splTerm) bool {
	if term.field == "" {
		return matchesFreeText(ev, term.value)
	}
	val, ok := lookupEventField(ev, term.field)
	if !ok {
		return false
	}
	return matchWildcardFold(term.value, val)
}

func lookupEventField(ev Event, field string) (string, bool) {
	switch strings.ToLower(field) {
	case "index":
		return ev.Index, true
	case "source":
		return ev.Source, true
	case "sourcetype":
		return ev.Sourcetype, true
	case "host":
		return ev.Host, true
	case "severity", "level":
		return ev.Severity, true
	case "category":
		return ev.Category, true
	case "protocol":
		return ev.Protocol, true
	case "id":
		return ev.ID, true
	case "_raw", "raw", "message":
		return ev.Raw, true
	case "_time":
		return ev.Timestamp, true
	}
	if ev.Fields != nil {
		for k, v := range ev.Fields {
			if strings.EqualFold(k, field) {
				return fmt.Sprint(v), true
			}
		}
	}
	if m, ok := ev.Event.(map[string]any); ok {
		for k, v := range m {
			if strings.EqualFold(k, field) {
				return fmt.Sprint(v), true
			}
		}
	}
	return "", false
}

func matchesFreeText(ev Event, needle string) bool {
	needle = strings.TrimSpace(needle)
	if needle == "" || needle == "*" {
		return true
	}
	haystack := buildSearchableText(ev)
	if strings.Contains(needle, "*") {
		return matchWildcardFold("*"+needle+"*", haystack)
	}
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

func buildSearchableText(ev Event) string {
	var b strings.Builder
	b.WriteString(ev.Raw)
	b.WriteByte(' ')
	b.WriteString(ev.Index)
	b.WriteByte(' ')
	b.WriteString(ev.Host)
	b.WriteByte(' ')
	b.WriteString(ev.Source)
	b.WriteByte(' ')
	b.WriteString(ev.Sourcetype)
	b.WriteByte(' ')
	b.WriteString(ev.Category)
	b.WriteByte(' ')
	b.WriteString(ev.Severity)
	b.WriteByte(' ')
	b.WriteString(ev.Protocol)
	if len(ev.Fields) > 0 {
		if raw, err := json.Marshal(ev.Fields); err == nil {
			b.WriteByte(' ')
			b.Write(raw)
		}
	}
	if ev.Event != nil {
		if s, ok := ev.Event.(string); ok {
			if s != ev.Raw {
				b.WriteByte(' ')
				b.WriteString(s)
			}
		} else if raw, err := json.Marshal(ev.Event); err == nil {
			b.WriteByte(' ')
			b.Write(raw)
		}
	}
	return b.String()
}

func matchWildcardFold(pattern, value string) bool {
	p := strings.ToLower(pattern)
	v := strings.ToLower(value)
	if p == "*" {
		return true
	}
	if !strings.Contains(p, "*") {
		return p == v
	}
	// Match wildcard '*' across arbitrary characters (including '/').
	return wildcardMatch(p, v)
}

func wildcardMatch(pattern, s string) bool {
	if !strings.Contains(s, "/") && !strings.Contains(pattern, "/") {
		if ok, err := path.Match(pattern, s); err == nil {
			return ok
		}
	}
	px, sx := 0, 0
	starIdx, matchIdx := -1, 0
	for sx < len(s) {
		if px < len(pattern) && pattern[px] == s[sx] {
			px++
			sx++
		} else if px < len(pattern) && pattern[px] == '*' {
			starIdx = px
			matchIdx = sx
			px++
		} else if starIdx != -1 {
			px = starIdx + 1
			matchIdx++
			sx = matchIdx
		} else {
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

func eventToSearchResult(ev Event) SearchResult {
	res := SearchResult{
		"id":         ev.ID,
		"_time":      ev.Timestamp,
		"time":       ev.Time,
		"index":      ev.Index,
		"host":       ev.Host,
		"source":     ev.Source,
		"sourcetype": ev.Sourcetype,
		"_raw":       ev.Raw,
	}
	if ev.Category != "" {
		res["category"] = ev.Category
	}
	if ev.Severity != "" {
		res["severity"] = ev.Severity
	}
	if ev.Protocol != "" {
		res["protocol"] = ev.Protocol
	}
	if len(ev.Fields) > 0 {
		res["fields"] = ev.Fields
		for k, v := range ev.Fields {
			if _, exists := res[k]; !exists {
				res[k] = v
			}
		}
	}
	if m, ok := ev.Event.(map[string]any); ok {
		for k, v := range m {
			if _, exists := res[k]; !exists {
				res[k] = v
			}
		}
	}
	return res
}

// executeSPL filters events and applies supported SPL pipe commands, returning results
// along with the total matched event count prior to aggregating pipe stages.
func executeSPL(rawQuery string, events []Event) ([]SearchResult, int) {
	q := parseSPL(rawQuery)
	matched := make([]Event, 0)
	for _, ev := range events {
		if q.matchEvent(ev) {
			matched = append(matched, ev)
		}
	}
	// Default Splunk order: newest first.
	sortEventsNewestFirst(matched)
	eventCount := len(matched)

	results := make([]SearchResult, 0, len(matched))
	for _, ev := range matched {
		results = append(results, eventToSearchResult(ev))
	}

	for _, pipeCmd := range q.pipes {
		results = applyPipeCommand(pipeCmd, results)
	}
	return results, eventCount
}

func sortEventsNewestFirst(events []Event) {
	sort.Slice(events, func(i, j int) bool {
		if events[i].Time == events[j].Time {
			if events[i].Seq == events[j].Seq {
				return events[i].ID > events[j].ID
			}
			return events[i].Seq > events[j].Seq
		}
		return events[i].Time > events[j].Time
	})
}

func applyPipeCommand(cmd string, rows []SearchResult) []SearchResult {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return rows
	}
	verb := strings.ToLower(fields[0])
	switch verb {
	case "head":
		n := 10
		if len(fields) >= 2 {
			if parsed, err := strconv.Atoi(fields[1]); err == nil && parsed >= 0 {
				n = parsed
			}
		}
		if n < len(rows) {
			return rows[:n]
		}
		return rows
	case "tail":
		n := 10
		if len(fields) >= 2 {
			if parsed, err := strconv.Atoi(fields[1]); err == nil && parsed >= 0 {
				n = parsed
			}
		}
		if n < len(rows) {
			return rows[len(rows)-n:]
		}
		return rows
	case "reverse":
		out := make([]SearchResult, len(rows))
		for i := range rows {
			out[i] = rows[len(rows)-1-i]
		}
		return out
	case "stats":
		return applyStatsPipe(fields[1:], rows)
	default:
		return rows
	}
}

func applyStatsPipe(args []string, rows []SearchResult) []SearchResult {
	// Support "stats count" and "stats count by <field>".
	byIdx := -1
	for i, a := range args {
		if strings.EqualFold(a, "by") {
			byIdx = i
			break
		}
	}
	if byIdx == -1 || byIdx+1 >= len(args) {
		return []SearchResult{{"count": len(rows)}}
	}
	groupField := strings.TrimSuffix(args[byIdx+1], ",")
	counts := make(map[string]int)
	for _, r := range rows {
		val := ""
		if v, ok := r[groupField]; ok && v != nil {
			val = fmt.Sprint(v)
		}
		counts[val]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]SearchResult, 0, len(keys))
	for _, k := range keys {
		out = append(out, SearchResult{
			groupField: k,
			"count":    counts[k],
		})
	}
	return out
}
