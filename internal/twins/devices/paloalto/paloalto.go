package paloalto

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/devices/sshutil"
)

// SecurityRule models a PAN-OS security policy rule.
type SecurityRule struct {
	Name        string `json:"name" yaml:"name"`
	From        string `json:"from" yaml:"from"`
	To          string `json:"to" yaml:"to"`
	Source      string `json:"source" yaml:"source"`
	Destination string `json:"destination" yaml:"destination"`
	Application string `json:"application" yaml:"application"`
	Service     string `json:"service" yaml:"service"`
	Action      string `json:"action" yaml:"action"` // allow | deny | drop
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// DeviceState persists candidate & running PAN-OS configuration in the unified store.
type DeviceState struct {
	Hostname       string            `json:"hostname"`
	Model          string            `json:"model"`
	Version        string            `json:"version"`
	Serial         string            `json:"serial"`
	Username       string            `json:"username"`
	Password       string            `json:"password"`
	APIKey         string            `json:"api_key"`
	RunningRules   []SecurityRule    `json:"running_rules"`
	CandidateRules []SecurityRule    `json:"candidate_rules"`
	AddressObjects map[string]string `json:"address_objects"`
	CommitCount    int               `json:"commit_count"`
}

// Twin implements a Palo Alto PAN-OS Firewall DeviceTwin (XML API + mock SSH CLI).
type Twin struct {
	id       string
	ip       netip.Addr
	hostname string
	repo     *store.RecordRepository
	mu       sync.Mutex
}

// New creates a Palo Alto firewall device twin.
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	t := &Twin{
		id:       id,
		ip:       ip,
		hostname: hostname,
		repo:     st.NewRepository("device:" + id),
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string          { return t.id }
func (t *Twin) Vendor() string      { return "paloalto" }
func (t *Twin) IP() netip.Addr      { return t.ip }
func (t *Twin) Hostname() string    { return t.hostname }

func (t *Twin) baselineState() DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}
	baseRules := []SecurityRule{
		{
			Name:        "allow-outbound-web",
			From:        "trust",
			To:          "untrust",
			Source:      "10.10.0.0/16",
			Destination: "any",
			Application: "web-browsing",
			Service:     "application-default",
			Action:      "allow",
		},
		{
			Name:        "intrazone-default",
			From:        "any",
			To:          "any",
			Source:      "any",
			Destination: "any",
			Application: "any",
			Service:     "any",
			Action:      "allow",
		},
	}
	return DeviceState{
		Hostname:       shortHost,
		Model:          "PA-3420",
		Version:        "11.1.2-h3",
		Serial:         "024101009912",
		Username:       "admin",
		Password:       "simverse",
		APIKey:         "SIMVERSE_PANOS_API_KEY",
		RunningRules:   append([]SecurityRule(nil), baseRules...),
		CandidateRules: append([]SecurityRule(nil), baseRules...),
		AddressObjects: map[string]string{
			"corp-net": "10.10.0.0/16",
		},
	}
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
		st = t.baselineState()
		_ = t.repo.Put(ctx, "state", "current", st)
	}
	if st.AddressObjects == nil {
		st.AddressObjects = make(map[string]string)
	}
	return st
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.repo.ClearTwin(ctx); err != nil {
		return err
	}
	return t.repo.Put(ctx, "state", "current", t.baselineState())
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Model          string            `json:"model"`
		Version        string            `json:"version"`
		Username       string            `json:"username"`
		Password       string            `json:"password"`
		APIKey         string            `json:"api_key"`
		Rules          []SecurityRule    `json:"rules"`
		AddressObjects map[string]string `json:"address_objects"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode paloalto seed: %w", err)
	}

	st := t.baselineState()
	if seed.Model != "" {
		st.Model = seed.Model
	}
	if seed.Version != "" {
		st.Version = seed.Version
	}
	if seed.Username != "" {
		st.Username = seed.Username
	}
	if seed.Password != "" {
		st.Password = seed.Password
	}
	if seed.APIKey != "" {
		st.APIKey = seed.APIKey
	}
	if len(seed.Rules) > 0 {
		normalized := make([]SecurityRule, 0, len(seed.Rules))
		for _, r := range seed.Rules {
			normalized = append(normalized, normalizeRule(r))
		}
		st.RunningRules = normalized
		st.CandidateRules = append([]SecurityRule(nil), normalized...)
	}
	for k, v := range seed.AddressObjects {
		st.AddressObjects[k] = v
	}

	return t.repo.Put(ctx, "state", "current", st)
}

// HandleHTTP serves the PAN-OS XML API (/api/) and a JSON status endpoint (/status).
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.URL.Path == "/status" || r.URL.Path == "/" {
		t.mu.Lock()
		st := t.loadStateLocked(ctx)
		t.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              t.id,
			"vendor":          "paloalto",
			"ip":              t.ip.String(),
			"hostname":        t.hostname,
			"model":           st.Model,
			"version":         st.Version,
			"running_rules":   st.RunningRules,
			"candidate_rules": st.CandidateRules,
			"commit_count":    st.CommitCount,
		})
		return
	}

	_ = r.ParseForm()
	reqType := strings.ToLower(firstParam(r, "type"))
	if reqType == "" {
		writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>missing type parameter</line></msg></response>`)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.loadStateLocked(ctx)

	switch reqType {
	case "keygen":
		user := firstParam(r, "user")
		pass := firstParam(r, "password")
		if user != st.Username || pass != st.Password {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid credentials.</msg></result></response>`)
			return
		}
		writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success"><result><key>%s</key></result></response>`, xmlEscape(st.APIKey)))

	case "op":
		if !t.checkAPIKey(r, st.APIKey) {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid API key</msg></result></response>`)
			return
		}
		cmd := strings.ToLower(firstParam(r, "cmd"))
		switch {
		case strings.Contains(cmd, "system") && strings.Contains(cmd, "info"):
			writeXML(w, http.StatusOK, fmt.Sprintf(
				`<response status="success"><result><system><hostname>%s</hostname><ip-address>%s</ip-address><model>%s</model><sw-version>%s</sw-version><serial>%s</serial></system></result></response>`,
				xmlEscape(st.Hostname), xmlEscape(t.ip.String()), xmlEscape(st.Model), xmlEscape(st.Version), xmlEscape(st.Serial),
			))
		case strings.Contains(cmd, "security-policy"):
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success"><result><rules>%s</rules></result></response>`, renderRulesXML(st.RunningRules)))
		default:
			writeXML(w, http.StatusOK, `<response status="success"><result><msg>ok</msg></result></response>`)
		}

	case "config":
		if !t.checkAPIKey(r, st.APIKey) {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid API key</msg></result></response>`)
			return
		}
		action := strings.ToLower(firstParam(r, "action"))
		xpath := firstParam(r, "xpath")
		element := firstParam(r, "element")

		switch action {
		case "get", "show":
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success"><result><rules>%s</rules></result></response>`, renderRulesXML(st.RunningRules)))
		case "set", "edit":
			rule, err := parseRuleElementXML(element, xpath)
			if err != nil {
				writeXML(w, http.StatusBadRequest, fmt.Sprintf(`<response status="error"><msg><line>%s</line></msg></response>`, xmlEscape(err.Error())))
				return
			}
			st.CandidateRules = upsertRule(st.CandidateRules, rule)
			_ = t.repo.Put(ctx, "state", "current", st)
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success" code="20"><msg>command succeeded: rule %s staged in candidate config</msg></response>`, xmlEscape(rule.Name)))
		case "delete":
			name := extractEntryNameFromXPath(xpath)
			if name == "" {
				writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>missing @name in xpath</line></msg></response>`)
				return
			}
			st.CandidateRules = deleteRule(st.CandidateRules, name)
			_ = t.repo.Put(ctx, "state", "current", st)
			writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success" code="20"><msg>command succeeded: rule %s deleted from candidate config</msg></response>`, xmlEscape(name)))
		default:
			writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>unsupported config action</line></msg></response>`)
		}

	case "commit":
		if !t.checkAPIKey(r, st.APIKey) {
			writeXML(w, http.StatusForbidden, `<response status="error" code="403"><result><msg>Invalid API key</msg></result></response>`)
			return
		}
		st.RunningRules = append([]SecurityRule(nil), st.CandidateRules...)
		st.CommitCount++
		_ = t.repo.Put(ctx, "state", "current", st)
		writeXML(w, http.StatusOK, fmt.Sprintf(`<response status="success" code="19"><result><msg><line>Configuration committed successfully</line></msg><job>%d</job></result></response>`, st.CommitCount))

	default:
		writeXML(w, http.StatusBadRequest, `<response status="error"><msg><line>unsupported type</line></msg></response>`)
	}
}

func (t *Twin) checkAPIKey(r *http.Request, expected string) bool {
	if expected == "" {
		return true
	}
	key := firstParam(r, "key")
	if key == "" {
		key = r.Header.Get("X-PAN-KEY")
	}
	return key == expected
}

// HandleSSH serves an interactive or exec PAN-OS mock CLI sharing persistent state with the XML API.
func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return sshutil.ServeConn(ctx, conn, st.Username, st.Password, func() sshutil.SessionHandler {
		return &panSession{twin: t, host: st.Hostname}
	})
}

// HandleSNMP is not primary on PAN-OS in v0.1; returns nil cleanly.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	return nil, nil
}

type panSession struct {
	twin       *Twin
	host       string
	configMode bool
}

func (s *panSession) Banner() string {
	return fmt.Sprintf("PAN-OS %s (Simverse Firewall Twin %s)", s.host, s.twin.IP())
}

func (s *panSession) Prompt() string {
	if s.configMode {
		return fmt.Sprintf("admin@%s# ", s.host)
	}
	return fmt.Sprintf("admin@%s> ", s.host)
}

func (s *panSession) Exec(ctx context.Context, line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	lower := strings.ToLower(line)

	switch {
	case lower == "exit" || lower == "quit":
		if s.configMode {
			s.configMode = false
			return "Exiting configuration mode", false
		}
		return "logout", true
	case lower == "configure":
		s.configMode = true
		return "Entering configuration mode", false
	case lower == "help" || lower == "?":
		return "Commands: show system info | show running security-policy | configure | set rulebase security rules <name> ... | delete rulebase security rules <name> | commit | exit", false
	case lower == "show system info":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		return fmt.Sprintf("hostname: %s\nip-address: %s\nmodel: %s\nsw-version: %s\nserial: %s\ncommits: %d",
			st.Hostname, s.twin.IP(), st.Model, st.Version, st.Serial, st.CommitCount), false
	case lower == "show running security-policy":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		s.twin.mu.Unlock()
		var b strings.Builder
		for _, r := range st.RunningRules {
			fmt.Fprintf(&b, "%q { from %s; source %s; to %s; destination %s; application %s; action %s; }\n",
				r.Name, r.From, r.Source, r.To, r.Destination, r.Application, r.Action)
		}
		return strings.TrimRight(b.String(), "\n"), false
	case lower == "commit":
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.RunningRules = append([]SecurityRule(nil), st.CandidateRules...)
		st.CommitCount++
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Configuration committed successfully (job %d)", st.CommitCount), false
	case strings.HasPrefix(lower, "set rulebase security rules "):
		rule := parseSetRuleCLI(line)
		if rule.Name == "" {
			return "Invalid syntax: set rulebase security rules <name> [from <z>] [to <z>] [source <ip>] [destination <ip>] [action <allow|deny>]", false
		}
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.CandidateRules = upsertRule(st.CandidateRules, rule)
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Rule %q updated in candidate configuration", rule.Name), false
	case strings.HasPrefix(lower, "delete rulebase security rules "):
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return "Invalid syntax: delete rulebase security rules <name>", false
		}
		name := fields[4]
		s.twin.mu.Lock()
		st := s.twin.loadStateLocked(ctx)
		st.CandidateRules = deleteRule(st.CandidateRules, name)
		_ = s.twin.repo.Put(ctx, "state", "current", st)
		s.twin.mu.Unlock()
		return fmt.Sprintf("Rule %q deleted from candidate configuration", name), false
	default:
		return fmt.Sprintf("Unknown command: %s", line), false
	}
}

func parseSetRuleCLI(line string) SecurityRule {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return SecurityRule{}
	}
	r := SecurityRule{Name: fields[4]}
	for i := 5; i+1 < len(fields); i += 2 {
		switch strings.ToLower(fields[i]) {
		case "from":
			r.From = fields[i+1]
		case "to":
			r.To = fields[i+1]
		case "source":
			r.Source = fields[i+1]
		case "destination":
			r.Destination = fields[i+1]
		case "application":
			r.Application = fields[i+1]
		case "service":
			r.Service = fields[i+1]
		case "action":
			r.Action = strings.ToLower(fields[i+1])
		}
	}
	return normalizeRule(r)
}

func normalizeRule(r SecurityRule) SecurityRule {
	if r.From == "" {
		r.From = "any"
	}
	if r.To == "" {
		r.To = "any"
	}
	if r.Source == "" {
		r.Source = "any"
	}
	if r.Destination == "" {
		r.Destination = "any"
	}
	if r.Application == "" {
		r.Application = "any"
	}
	if r.Service == "" {
		r.Service = "application-default"
	}
	if r.Action == "" {
		r.Action = "deny"
	}
	return r
}

func upsertRule(rules []SecurityRule, rule SecurityRule) []SecurityRule {
	for i := range rules {
		if rules[i].Name == rule.Name {
			rules[i] = rule
			return rules
		}
	}
	return append(rules, rule)
}

func deleteRule(rules []SecurityRule, name string) []SecurityRule {
	out := make([]SecurityRule, 0, len(rules))
	for _, r := range rules {
		if r.Name != name {
			out = append(out, r)
		}
	}
	return out
}

type xmlEntry struct {
	Name        string   `xml:"name,attr"`
	From        []string `xml:"from>member"`
	To          []string `xml:"to>member"`
	Source      []string `xml:"source>member"`
	Destination []string `xml:"destination>member"`
	Application []string `xml:"application>member"`
	Service     []string `xml:"service>member"`
	Action      string   `xml:"action"`
	Description string   `xml:"description"`
}

func parseRuleElementXML(element, xpath string) (SecurityRule, error) {
	var e xmlEntry
	if err := xml.Unmarshal([]byte(element), &e); err != nil {
		// Also accept fragment wrapped without <entry> if xpath supplies @name.
		wrapped := "<entry>" + element + "</entry>"
		if err2 := xml.Unmarshal([]byte(wrapped), &e); err2 != nil {
			return SecurityRule{}, fmt.Errorf("invalid PAN-OS XML element: %w", err)
		}
	}
	if e.Name == "" {
		e.Name = extractEntryNameFromXPath(xpath)
	}
	if e.Name == "" {
		return SecurityRule{}, fmt.Errorf("rule name required via <entry name=...> or xpath @name")
	}
	return normalizeRule(SecurityRule{
		Name:        e.Name,
		From:        firstOrEmpty(e.From),
		To:          firstOrEmpty(e.To),
		Source:      firstOrEmpty(e.Source),
		Destination: firstOrEmpty(e.Destination),
		Application: firstOrEmpty(e.Application),
		Service:     firstOrEmpty(e.Service),
		Action:      strings.TrimSpace(e.Action),
		Description: strings.TrimSpace(e.Description),
	}), nil
}

var xpathNameRe = regexp.MustCompile(`@name=['"]([^'"]+)['"]`)

func extractEntryNameFromXPath(xpath string) string {
	m := xpathNameRe.FindStringSubmatch(xpath)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func renderRulesXML(rules []SecurityRule) string {
	sorted := append([]SecurityRule(nil), rules...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var b strings.Builder
	for _, r := range sorted {
		fmt.Fprintf(&b,
			`<entry name="%s"><from><member>%s</member></from><to><member>%s</member></to><source><member>%s</member></source><destination><member>%s</member></destination><application><member>%s</member></application><service><member>%s</member></service><action>%s</action></entry>`,
			xmlEscape(r.Name), xmlEscape(r.From), xmlEscape(r.To), xmlEscape(r.Source),
			xmlEscape(r.Destination), xmlEscape(r.Application), xmlEscape(r.Service), xmlEscape(r.Action),
		)
	}
	return b.String()
}

func firstOrEmpty(s []string) string {
	if len(s) > 0 {
		return strings.TrimSpace(s[0])
	}
	return ""
}

func firstParam(r *http.Request, key string) string {
	if v := r.URL.Query().Get(key); v != "" {
		return v
	}
	return r.FormValue(key)
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeXML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
