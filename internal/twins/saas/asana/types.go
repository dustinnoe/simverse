package asana

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CompactRef represents an Asana compact resource reference.
type CompactRef struct {
	GID             string `json:"gid" yaml:"gid"`
	ResourceType    string `json:"resource_type" yaml:"resource_type"`
	ResourceSubtype string `json:"resource_subtype,omitempty" yaml:"resource_subtype,omitempty"`
	Name            string `json:"name,omitempty" yaml:"name,omitempty"`
}

// Workspace represents an Asana workspace or organization.
type Workspace struct {
	GID            string   `json:"gid" yaml:"gid"`
	ResourceType   string   `json:"resource_type" yaml:"resource_type"`
	Name           string   `json:"name" yaml:"name"`
	IsOrganization bool     `json:"is_organization" yaml:"is_organization"`
	EmailDomains   []string `json:"email_domains,omitempty" yaml:"email_domains,omitempty"`
}

func (w Workspace) compact() CompactRef {
	return CompactRef{
		GID:          w.GID,
		ResourceType: "workspace",
		Name:         w.Name,
	}
}

// User represents an Asana user.
type User struct {
	GID          string       `json:"gid" yaml:"gid"`
	ResourceType string       `json:"resource_type" yaml:"resource_type"`
	Name         string       `json:"name" yaml:"name"`
	Email        string       `json:"email,omitempty" yaml:"email,omitempty"`
	Workspaces   []CompactRef `json:"workspaces" yaml:"workspaces"`
}

func (u User) compact() CompactRef {
	return CompactRef{
		GID:          u.GID,
		ResourceType: "user",
		Name:         u.Name,
	}
}

// Project represents an Asana project.
type Project struct {
	GID          string      `json:"gid" yaml:"gid"`
	ResourceType string      `json:"resource_type" yaml:"resource_type"`
	Name         string      `json:"name" yaml:"name"`
	Notes        string      `json:"notes" yaml:"notes"`
	Archived     bool        `json:"archived" yaml:"archived"`
	Public       bool        `json:"public" yaml:"public"`
	Color        *string     `json:"color" yaml:"color"`
	DueOn        *string     `json:"due_on" yaml:"due_on"`
	Workspace    CompactRef  `json:"workspace" yaml:"workspace"`
	Owner        *CompactRef `json:"owner" yaml:"owner"`
	CreatedAt    string      `json:"created_at" yaml:"created_at"`
	ModifiedAt   string      `json:"modified_at" yaml:"modified_at"`
	PermalinkURL string      `json:"permalink_url,omitempty" yaml:"permalink_url,omitempty"`
}

func (p Project) compact() CompactRef {
	return CompactRef{
		GID:          p.GID,
		ResourceType: "project",
		Name:         p.Name,
	}
}

// Section represents a section within an Asana project.
type Section struct {
	GID          string     `json:"gid" yaml:"gid"`
	ResourceType string     `json:"resource_type" yaml:"resource_type"`
	Name         string     `json:"name" yaml:"name"`
	Project      CompactRef `json:"project" yaml:"project"`
	CreatedAt    string     `json:"created_at" yaml:"created_at"`
	Order        int64      `json:"-" yaml:"-"`
}

type storedSection struct {
	Section Section `json:"section"`
	Order   int64   `json:"order"`
}

func (s Section) compact() CompactRef {
	return CompactRef{
		GID:          s.GID,
		ResourceType: "section",
		Name:         s.Name,
	}
}

// Membership associates a task with a project and an optional section within that project.
type Membership struct {
	Project CompactRef  `json:"project" yaml:"project"`
	Section *CompactRef `json:"section" yaml:"section"`
}

// CustomFieldEnumOption represents an enum value on a custom field.
type CustomFieldEnumOption struct {
	GID          string `json:"gid" yaml:"gid"`
	ResourceType string `json:"resource_type" yaml:"resource_type"`
	Name         string `json:"name" yaml:"name"`
	Enabled      bool   `json:"enabled" yaml:"enabled"`
}

// CustomField represents an Asana custom field value on a task.
type CustomField struct {
	GID             string                 `json:"gid" yaml:"gid"`
	ResourceType    string                 `json:"resource_type" yaml:"resource_type"`
	ResourceSubtype string                 `json:"resource_subtype,omitempty" yaml:"resource_subtype,omitempty"`
	Name            string                 `json:"name" yaml:"name"`
	Type            string                 `json:"type" yaml:"type"`
	DisplayValue    *string                `json:"display_value" yaml:"display_value"`
	TextValue       *string                `json:"text_value,omitempty" yaml:"text_value,omitempty"`
	NumberValue     *float64               `json:"number_value,omitempty" yaml:"number_value,omitempty"`
	EnumValue       *CustomFieldEnumOption `json:"enum_value,omitempty" yaml:"enum_value,omitempty"`
}

// Task represents an Asana task or subtask.
type Task struct {
	GID             string        `json:"gid" yaml:"gid"`
	ResourceType    string        `json:"resource_type" yaml:"resource_type"`
	ResourceSubtype string        `json:"resource_subtype" yaml:"resource_subtype"`
	Name            string        `json:"name" yaml:"name"`
	Notes           string        `json:"notes" yaml:"notes"`
	HTMLNotes       string        `json:"html_notes,omitempty" yaml:"html_notes,omitempty"`
	Completed       bool          `json:"completed" yaml:"completed"`
	CompletedAt     *string       `json:"completed_at" yaml:"completed_at"`
	DueOn           *string       `json:"due_on" yaml:"due_on"`
	DueAt           *string       `json:"due_at,omitempty" yaml:"due_at,omitempty"`
	StartOn         *string       `json:"start_on,omitempty" yaml:"start_on,omitempty"`
	Assignee        *CompactRef   `json:"assignee" yaml:"assignee"`
	Workspace       CompactRef    `json:"workspace" yaml:"workspace"`
	Projects        []CompactRef  `json:"projects" yaml:"projects"`
	Memberships     []Membership  `json:"memberships" yaml:"memberships"`
	Parent          *CompactRef   `json:"parent" yaml:"parent"`
	CustomFields    []CustomField `json:"custom_fields" yaml:"custom_fields"`
	NumSubtasks     int           `json:"num_subtasks" yaml:"num_subtasks"`
	CreatedAt       string        `json:"created_at" yaml:"created_at"`
	ModifiedAt      string        `json:"modified_at" yaml:"modified_at"`
	PermalinkURL    string        `json:"permalink_url,omitempty" yaml:"permalink_url,omitempty"`
}

type storedTask struct {
	Task         Task     `json:"task"`
	Dependencies []string `json:"dependencies,omitempty"`
	Order        int64    `json:"order"`
}

func (tk Task) compact() CompactRef {
	sub := tk.ResourceSubtype
	if sub == "" {
		sub = "default_task"
	}
	return CompactRef{
		GID:             tk.GID,
		ResourceType:    "task",
		ResourceSubtype: sub,
		Name:            tk.Name,
	}
}

// Story represents a comment or activity story attached to an Asana task.
type Story struct {
	GID             string      `json:"gid" yaml:"gid"`
	ResourceType    string      `json:"resource_type" yaml:"resource_type"`
	ResourceSubtype string      `json:"resource_subtype" yaml:"resource_subtype"`
	Type            string      `json:"type" yaml:"type"`
	Text            string      `json:"text" yaml:"text"`
	HTMLText        string      `json:"html_text,omitempty" yaml:"html_text,omitempty"`
	IsPinned        bool        `json:"is_pinned" yaml:"is_pinned"`
	CreatedAt       string      `json:"created_at" yaml:"created_at"`
	CreatedBy       *CompactRef `json:"created_by" yaml:"created_by"`
	Target          CompactRef  `json:"target" yaml:"target"`
}

type storedStory struct {
	TaskGID string `json:"task_gid"`
	Order   int64  `json:"order"`
	Story   Story  `json:"story"`
}

// WebhookFilter restricts which Asana resource actions trigger a webhook delivery.
type WebhookFilter struct {
	ResourceType    string   `json:"resource_type" yaml:"resource_type"`
	ResourceSubtype string   `json:"resource_subtype,omitempty" yaml:"resource_subtype,omitempty"`
	Action          string   `json:"action,omitempty" yaml:"action,omitempty"`
	Fields          []string `json:"fields,omitempty" yaml:"fields,omitempty"`
}

// Webhook represents a public Asana webhook subscription.
type Webhook struct {
	GID           string          `json:"gid" yaml:"gid"`
	ResourceType  string          `json:"resource_type" yaml:"resource_type"`
	Resource      CompactRef      `json:"resource" yaml:"resource"`
	Target        string          `json:"target" yaml:"target"`
	Active        bool            `json:"active" yaml:"active"`
	CreatedAt     string          `json:"created_at" yaml:"created_at"`
	LastFailureAt *string         `json:"last_failure_at" yaml:"last_failure_at"`
	LastSuccessAt *string         `json:"last_success_at" yaml:"last_success_at"`
	Filters       []WebhookFilter `json:"filters" yaml:"filters"`
}

type storedWebhook struct {
	Webhook      Webhook `json:"webhook"`
	WorkspaceGID string  `json:"workspace_gid,omitempty"`
	Secret       string  `json:"secret"`
}

// WebhookEvent represents a single event inside an Asana outbound webhook delivery body.
type WebhookEvent struct {
	User      *CompactRef    `json:"user,omitempty"`
	CreatedAt string         `json:"created_at"`
	Action    string         `json:"action"`
	Resource  CompactRef     `json:"resource"`
	Parent    *CompactRef    `json:"parent,omitempty"`
	Change    map[string]any `json:"change,omitempty"`
}

// newGID generates an Asana-style 16-digit numeric string GID starting with "120".
func newGID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	n := binary.BigEndian.Uint64(b[:]) % 10000000000000
	return fmt.Sprintf("120%013d", n)
}

func strPtr(s string) *string {
	v := s
	return &v
}

func trimStrPtr(raw any) (*string, bool) {
	if raw == nil {
		return nil, true
	}
	s, ok := raw.(string)
	if !ok {
		return nil, false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, true
	}
	return &s, true
}

// extractGID extracts a GID string from either a string value or a map containing "gid".
func extractGID(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if g, ok := x["gid"].(string); ok {
			return strings.TrimSpace(g)
		}
	case float64:
		return strconv.FormatInt(int64(x), 10)
	}
	return ""
}

// extractGIDSlice extracts a list of GIDs from []any or []string.
func extractGIDSlice(v any) []string {
	if v == nil {
		return nil
	}
	var out []string
	switch x := v.(type) {
	case []string:
		for _, s := range x {
			s = strings.TrimSpace(s)
			if s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, item := range x {
			if g := extractGID(item); g != "" {
				out = append(out, g)
			}
		}
	case string:
		for _, part := range strings.Split(x, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// mergeCustomFields merges an Asana custom_fields input (either map[gid]val or []CustomField)
// into existing custom fields and returns a deterministically sorted slice.
func mergeCustomFields(existing []CustomField, raw any) []CustomField {
	byGID := make(map[string]CustomField, len(existing))
	for _, cf := range existing {
		if cf.GID != "" {
			byGID[cf.GID] = cf
		}
	}

	switch v := raw.(type) {
	case map[string]any:
		for gid, val := range v {
			gid = strings.TrimSpace(gid)
			if gid == "" {
				continue
			}
			if val == nil {
				delete(byGID, gid)
				continue
			}
			byGID[gid] = customFieldFromValue(gid, byGID[gid].Name, val)
		}
	case []any:
		b, err := json.Marshal(v)
		if err == nil {
			var list []CustomField
			if err := json.Unmarshal(b, &list); err == nil {
				for _, cf := range list {
					if cf.GID == "" {
						continue
					}
					cf.ResourceType = "custom_field"
					if cf.Name == "" {
						cf.Name = cf.GID
					}
					if cf.Type == "" {
						if cf.NumberValue != nil {
							cf.Type = "number"
						} else if cf.EnumValue != nil {
							cf.Type = "enum"
						} else {
							cf.Type = "text"
						}
					}
					if cf.ResourceSubtype == "" {
						cf.ResourceSubtype = cf.Type
					}
					if cf.DisplayValue == nil {
						switch {
						case cf.TextValue != nil:
							cf.DisplayValue = strPtr(*cf.TextValue)
						case cf.NumberValue != nil:
							cf.DisplayValue = strPtr(strconv.FormatFloat(*cf.NumberValue, 'f', -1, 64))
						case cf.EnumValue != nil && cf.EnumValue.Name != "":
							cf.DisplayValue = strPtr(cf.EnumValue.Name)
						}
					}
					byGID[cf.GID] = cf
				}
			}
		}
	}

	out := make([]CustomField, 0, len(byGID))
	for _, cf := range byGID {
		out = append(out, cf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GID < out[j].GID })
	return out
}

func customFieldFromValue(gid, existingName string, val any) CustomField {
	name := existingName
	if name == "" {
		name = gid
	}
	cf := CustomField{
		GID:          gid,
		ResourceType: "custom_field",
		Name:         name,
	}
	switch x := val.(type) {
	case float64:
		v := x
		disp := strconv.FormatFloat(v, 'f', -1, 64)
		cf.Type = "number"
		cf.ResourceSubtype = "number"
		cf.NumberValue = &v
		cf.DisplayValue = &disp
	case int:
		v := float64(x)
		disp := strconv.Itoa(x)
		cf.Type = "number"
		cf.ResourceSubtype = "number"
		cf.NumberValue = &v
		cf.DisplayValue = &disp
	case map[string]any:
		enumGID := extractGID(x)
		enumName, _ := x["name"].(string)
		if enumName == "" {
			enumName = enumGID
		}
		cf.Type = "enum"
		cf.ResourceSubtype = "enum"
		cf.EnumValue = &CustomFieldEnumOption{
			GID:          enumGID,
			ResourceType: "enum_option",
			Name:         enumName,
			Enabled:      true,
		}
		cf.DisplayValue = strPtr(enumName)
	default:
		s := fmt.Sprint(x)
		cf.Type = "text"
		cf.ResourceSubtype = "text"
		cf.TextValue = &s
		cf.DisplayValue = &s
	}
	return cf
}
