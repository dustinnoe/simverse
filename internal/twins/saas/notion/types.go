package notion

import (
	"fmt"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
)

const (
	defaultBotID         = "10000000-0000-0000-0000-000000000001"
	defaultAdminUserID   = "10000000-0000-0000-0000-000000000002"
	defaultWorkspaceID   = "20000000-0000-0000-0000-000000000001"
	defaultWorkspaceName = "Simverse Workspace"
	defaultAPIVersion    = "2022-06-28"
)

// PartialUser is the compact user reference embedded in created_by / last_edited_by fields.
type PartialUser struct {
	Object string `json:"object" yaml:"object"`
	ID     string `json:"id" yaml:"id"`
}

// User represents a Notion workspace user (person or bot).
type User struct {
	Object    string      `json:"object" yaml:"object"`
	ID        string      `json:"id" yaml:"id"`
	Type      string      `json:"type,omitempty" yaml:"type,omitempty"`
	Name      string      `json:"name,omitempty" yaml:"name,omitempty"`
	AvatarURL *string     `json:"avatar_url" yaml:"avatar_url,omitempty"`
	Person    *PersonInfo `json:"person,omitempty" yaml:"person,omitempty"`
	Bot       *BotInfo    `json:"bot,omitempty" yaml:"bot,omitempty"`
}

// PersonInfo holds email details for a "person" Notion user.
type PersonInfo struct {
	Email string `json:"email,omitempty" yaml:"email,omitempty"`
}

// BotInfo holds workspace ownership metadata for a "bot" Notion integration user.
type BotInfo struct {
	Owner         *BotOwner `json:"owner,omitempty" yaml:"owner,omitempty"`
	WorkspaceName string    `json:"workspace_name,omitempty" yaml:"workspace_name,omitempty"`
}

// BotOwner describes the owner of a Notion integration bot.
type BotOwner struct {
	Type      string `json:"type" yaml:"type"`
	Workspace bool   `json:"workspace,omitempty" yaml:"workspace,omitempty"`
}

// Parent describes the parent container of a Notion page, database, block, or comment.
type Parent struct {
	Type       string `json:"type" yaml:"type"`
	DatabaseID string `json:"database_id,omitempty" yaml:"database_id,omitempty"`
	PageID     string `json:"page_id,omitempty" yaml:"page_id,omitempty"`
	BlockID    string `json:"block_id,omitempty" yaml:"block_id,omitempty"`
	Workspace  bool   `json:"workspace,omitempty" yaml:"workspace,omitempty"`
}

// RichText represents a single Notion rich text segment.
type RichText struct {
	Type        string           `json:"type,omitempty" yaml:"type,omitempty"`
	Text        *TextContent     `json:"text,omitempty" yaml:"text,omitempty"`
	Annotations *TextAnnotations `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	PlainText   string           `json:"plain_text" yaml:"plain_text"`
	Href        *string          `json:"href" yaml:"href,omitempty"`
}

// TextContent holds the text string and optional link for a rich text object.
type TextContent struct {
	Content string    `json:"content" yaml:"content"`
	Link    *TextLink `json:"link,omitempty" yaml:"link,omitempty"`
}

// TextLink represents an inline hyperlink inside rich text.
type TextLink struct {
	URL string `json:"url" yaml:"url"`
}

// TextAnnotations holds Notion rich text styling flags.
type TextAnnotations struct {
	Bold          bool   `json:"bold" yaml:"bold"`
	Italic        bool   `json:"italic" yaml:"italic"`
	Strikethrough bool   `json:"strikethrough" yaml:"strikethrough"`
	Underline     bool   `json:"underline" yaml:"underline"`
	Code          bool   `json:"code" yaml:"code"`
	Color         string `json:"color" yaml:"color"`
}

// Database represents a Notion database object.
type Database struct {
	Object         string         `json:"object" yaml:"object"`
	ID             string         `json:"id" yaml:"id"`
	CreatedTime    string         `json:"created_time" yaml:"created_time"`
	LastEditedTime string         `json:"last_edited_time" yaml:"last_edited_time"`
	CreatedBy      PartialUser    `json:"created_by" yaml:"created_by"`
	LastEditedBy   PartialUser    `json:"last_edited_by" yaml:"last_edited_by"`
	Title          []RichText     `json:"title" yaml:"title"`
	Description    []RichText     `json:"description" yaml:"description"`
	Icon           map[string]any `json:"icon" yaml:"icon,omitempty"`
	Cover          map[string]any `json:"cover" yaml:"cover,omitempty"`
	Properties     map[string]any `json:"properties" yaml:"properties"`
	Parent         Parent         `json:"parent" yaml:"parent"`
	URL            string         `json:"url" yaml:"url"`
	PublicURL      *string        `json:"public_url" yaml:"public_url,omitempty"`
	Archived       bool           `json:"archived" yaml:"archived"`
	InTrash        bool           `json:"in_trash" yaml:"in_trash"`
	IsInline       bool           `json:"is_inline" yaml:"is_inline"`
}

// Page represents a Notion page object.
type Page struct {
	Object         string         `json:"object" yaml:"object"`
	ID             string         `json:"id" yaml:"id"`
	CreatedTime    string         `json:"created_time" yaml:"created_time"`
	LastEditedTime string         `json:"last_edited_time" yaml:"last_edited_time"`
	CreatedBy      PartialUser    `json:"created_by" yaml:"created_by"`
	LastEditedBy   PartialUser    `json:"last_edited_by" yaml:"last_edited_by"`
	Cover          map[string]any `json:"cover" yaml:"cover,omitempty"`
	Icon           map[string]any `json:"icon" yaml:"icon,omitempty"`
	Parent         Parent         `json:"parent" yaml:"parent"`
	Archived       bool           `json:"archived" yaml:"archived"`
	InTrash        bool           `json:"in_trash" yaml:"in_trash"`
	Properties     map[string]any `json:"properties" yaml:"properties"`
	URL            string         `json:"url" yaml:"url"`
	PublicURL      *string        `json:"public_url" yaml:"public_url,omitempty"`
}

// BlockRecord persists a Notion block along with parent ordering metadata.
type BlockRecord struct {
	ID             string         `json:"id" yaml:"id"`
	Parent         Parent         `json:"parent" yaml:"parent"`
	ParentID       string         `json:"parent_id" yaml:"parent_id"`
	Order          int            `json:"order" yaml:"order"`
	CreatedTime    string         `json:"created_time" yaml:"created_time"`
	LastEditedTime string         `json:"last_edited_time" yaml:"last_edited_time"`
	CreatedBy      PartialUser    `json:"created_by" yaml:"created_by"`
	LastEditedBy   PartialUser    `json:"last_edited_by" yaml:"last_edited_by"`
	HasChildren    bool           `json:"has_children" yaml:"has_children"`
	Archived       bool           `json:"archived" yaml:"archived"`
	InTrash        bool           `json:"in_trash" yaml:"in_trash"`
	Type           string         `json:"type" yaml:"type"`
	Data           map[string]any `json:"data" yaml:"data"`
}

// ToAPI renders a BlockRecord in the exact Notion API block wire format.
func (b BlockRecord) ToAPI() map[string]any {
	out := map[string]any{
		"object":           "block",
		"id":               b.ID,
		"parent":           b.Parent,
		"created_time":     b.CreatedTime,
		"last_edited_time": b.LastEditedTime,
		"created_by":       b.CreatedBy,
		"last_edited_by":   b.LastEditedBy,
		"has_children":     b.HasChildren,
		"archived":         b.Archived,
		"in_trash":         b.InTrash,
		"type":             b.Type,
	}
	if b.Type != "" {
		payload := b.Data
		if payload == nil {
			payload = map[string]any{}
		}
		out[b.Type] = payload
	}
	return out
}

// Comment represents a Notion comment attached to a page or block discussion thread.
type Comment struct {
	Object         string      `json:"object" yaml:"object"`
	ID             string      `json:"id" yaml:"id"`
	Parent         Parent      `json:"parent" yaml:"parent"`
	DiscussionID   string      `json:"discussion_id" yaml:"discussion_id"`
	CreatedTime    string      `json:"created_time" yaml:"created_time"`
	LastEditedTime string      `json:"last_edited_time" yaml:"last_edited_time"`
	CreatedBy      PartialUser `json:"created_by" yaml:"created_by"`
	RichText       []RichText  `json:"rich_text" yaml:"rich_text"`
}

// Webhook represents a Notion outbound webhook subscription.
type Webhook struct {
	ID                string   `json:"id" yaml:"id"`
	URL               string   `json:"url" yaml:"url"`
	VerificationToken string   `json:"verification_token,omitempty" yaml:"verification_token,omitempty"`
	Secret            string   `json:"secret,omitempty" yaml:"secret,omitempty"`
	Events            []string `json:"events" yaml:"events"`
	Active            bool     `json:"active" yaml:"active"`
	CreatedTime       string   `json:"created_time" yaml:"created_time"`
}

func (w Webhook) signingSecret() string {
	if strings.TrimSpace(w.VerificationToken) != "" {
		return w.VerificationToken
	}
	return w.Secret
}

func defaultUsers() []User {
	return []User{
		{
			Object: "user",
			ID:     defaultBotID,
			Type:   "bot",
			Name:   "Simverse Integration",
			Bot: &BotInfo{
				Owner: &BotOwner{
					Type:      "workspace",
					Workspace: true,
				},
				WorkspaceName: defaultWorkspaceName,
			},
		},
		{
			Object: "user",
			ID:     defaultAdminUserID,
			Type:   "person",
			Name:   "Simverse Admin",
			Person: &PersonInfo{
				Email: "admin@simverse.local",
			},
		},
	}
}

// normalizeID converts 32-character hex Notion UUIDs into canonical hyphenated lowercase UUIDs,
// while preserving custom human-readable IDs used in scenario seeds.
func normalizeID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) == 32 && isHex(s) {
		low := strings.ToLower(s)
		return fmt.Sprintf("%s-%s-%s-%s-%s", low[0:8], low[8:12], low[12:16], low[16:20], low[20:32])
	}
	if len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		stripped := strings.ReplaceAll(s, "-", "")
		if len(stripped) == 32 && isHex(stripped) {
			return strings.ToLower(s)
		}
	}
	return s
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func notionURL(tld, id string) string {
	compact := strings.ReplaceAll(id, "-", "")
	return "https://notion." + tld + "/" + compact
}

func normalizeParent(p Parent) Parent {
	if p.DatabaseID != "" {
		p.DatabaseID = normalizeID(p.DatabaseID)
		if p.Type == "" {
			p.Type = "database_id"
		}
	}
	if p.PageID != "" {
		p.PageID = normalizeID(p.PageID)
		if p.Type == "" {
			p.Type = "page_id"
		}
	}
	if p.BlockID != "" {
		p.BlockID = normalizeID(p.BlockID)
		if p.Type == "" {
			p.Type = "block_id"
		}
	}
	if p.Workspace && p.Type == "" {
		p.Type = "workspace"
	}
	if p.Type == "workspace" {
		p.Workspace = true
	}
	return p
}

func parentTargetID(p Parent) string {
	switch p.Type {
	case "database_id":
		return p.DatabaseID
	case "page_id":
		return p.PageID
	case "block_id":
		return p.BlockID
	default:
		if p.PageID != "" {
			return p.PageID
		}
		if p.BlockID != "" {
			return p.BlockID
		}
		if p.DatabaseID != "" {
			return p.DatabaseID
		}
		return ""
	}
}

func defaultAnnotations() *TextAnnotations {
	return &TextAnnotations{
		Color: "default",
	}
}

func normalizeRichTextSlice(in []RichText) []RichText {
	if len(in) == 0 {
		return []RichText{}
	}
	out := make([]RichText, 0, len(in))
	for _, rt := range in {
		if rt.Type == "" {
			rt.Type = "text"
		}
		if rt.Text != nil {
			if rt.PlainText == "" {
				rt.PlainText = rt.Text.Content
			}
			if rt.Href == nil && rt.Text.Link != nil && rt.Text.Link.URL != "" {
				u := rt.Text.Link.URL
				rt.Href = &u
			}
		} else if rt.PlainText != "" && rt.Type == "text" {
			rt.Text = &TextContent{Content: rt.PlainText}
		}
		if rt.Annotations == nil {
			rt.Annotations = defaultAnnotations()
		} else if rt.Annotations.Color == "" {
			rt.Annotations.Color = "default"
		}
		out = append(out, rt)
	}
	return out
}

func normalizeRichTextAny(raw any) []any {
	arr, ok := raw.([]any)
	if !ok {
		return []any{}
	}
	out := make([]any, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cp := cloneMap(m)
		if _, hasType := cp["type"]; !hasType {
			cp["type"] = "text"
		}
		var plain string
		if p, ok := cp["plain_text"].(string); ok {
			plain = p
		}
		if textObj, ok := cp["text"].(map[string]any); ok {
			if content, ok := textObj["content"].(string); ok && plain == "" {
				plain = content
			}
			if _, hasLink := textObj["link"]; !hasLink {
				textObj["link"] = nil
			}
			cp["text"] = textObj
		} else if plain != "" && cp["type"] == "text" {
			cp["text"] = map[string]any{"content": plain, "link": nil}
		}
		cp["plain_text"] = plain
		if _, hasHref := cp["href"]; !hasHref {
			cp["href"] = nil
		}
		if ann, ok := cp["annotations"].(map[string]any); ok {
			if _, ok := ann["color"]; !ok {
				ann["color"] = "default"
			}
		} else {
			cp["annotations"] = map[string]any{
				"bold":          false,
				"italic":        false,
				"strikethrough": false,
				"underline":     false,
				"code":          false,
				"color":         "default",
			}
		}
		out = append(out, cp)
	}
	return out
}

func plainTextFromRichText(rts []RichText) string {
	var b strings.Builder
	for _, rt := range rts {
		if rt.PlainText != "" {
			b.WriteString(rt.PlainText)
		} else if rt.Text != nil {
			b.WriteString(rt.Text.Content)
		}
	}
	return b.String()
}

func plainTextFromAny(raw any) string {
	arr, ok := raw.([]any)
	if !ok {
		if s, ok := raw.(string); ok {
			return s
		}
		return ""
	}
	var b strings.Builder
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if p, ok := m["plain_text"].(string); ok && p != "" {
			b.WriteString(p)
			continue
		}
		if txt, ok := m["text"].(map[string]any); ok {
			if c, ok := txt["content"].(string); ok {
				b.WriteString(c)
			}
		}
	}
	return b.String()
}

var knownPropertyTypes = []string{
	"title", "rich_text", "number", "select", "multi_select", "status",
	"date", "people", "files", "checkbox", "url", "email", "phone_number",
	"formula", "relation", "rollup", "created_time", "created_by",
	"last_edited_time", "last_edited_by", "unique_id",
}

func inferPropertyType(prop map[string]any) string {
	if t, ok := prop["type"].(string); ok && t != "" {
		return t
	}
	for _, k := range knownPropertyTypes {
		if _, exists := prop[k]; exists {
			return k
		}
	}
	return ""
}

func normalizeDatabaseProperties(props map[string]any) map[string]any {
	if len(props) == 0 {
		return map[string]any{
			"Name": map[string]any{
				"id":    "title",
				"name":  "Name",
				"type":  "title",
				"title": map[string]any{},
			},
		}
	}
	out := make(map[string]any, len(props))
	for name, raw := range props {
		if raw == nil {
			continue
		}
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		cp := cloneMap(m)
		ptype := inferPropertyType(cp)
		if ptype == "" {
			ptype = "rich_text"
			cp[ptype] = map[string]any{}
		}
		cp["type"] = ptype
		if _, ok := cp["name"]; !ok {
			cp["name"] = name
		}
		if id, ok := cp["id"].(string); !ok || id == "" {
			if ptype == "title" {
				cp["id"] = "title"
			} else {
				cp["id"] = shortPropID(name)
			}
		}
		if _, exists := cp[ptype]; !exists {
			cp[ptype] = map[string]any{}
		}
		out[name] = cp
	}
	return out
}

func normalizePageProperties(props map[string]any, dbSchema map[string]any) map[string]any {
	if len(props) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(props))
	for name, raw := range props {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		cp := cloneMap(m)
		ptype := inferPropertyType(cp)
		var schemaID string
		if dbSchema != nil {
			if sm, ok := dbSchema[name].(map[string]any); ok {
				if ptype == "" {
					ptype = inferPropertyType(sm)
				}
				if sid, ok := sm["id"].(string); ok {
					schemaID = sid
				}
			}
		}
		if ptype != "" {
			cp["type"] = ptype
		}
		if id, ok := cp["id"].(string); !ok || id == "" {
			switch {
			case schemaID != "":
				cp["id"] = schemaID
			case ptype == "title":
				cp["id"] = "title"
			default:
				cp["id"] = shortPropID(name)
			}
		}
		switch ptype {
		case "title":
			cp["title"] = normalizeRichTextAny(cp["title"])
		case "rich_text":
			cp["rich_text"] = normalizeRichTextAny(cp["rich_text"])
		case "select", "status":
			if opt, ok := cp[ptype].(map[string]any); ok {
				optCp := cloneMap(opt)
				if _, hasID := optCp["id"]; !hasID {
					optCp["id"] = store.NewUUIDv7()
				}
				if _, hasColor := optCp["color"]; !hasColor {
					optCp["color"] = "default"
				}
				cp[ptype] = optCp
			}
		case "multi_select":
			if arr, ok := cp["multi_select"].([]any); ok {
				norm := make([]any, 0, len(arr))
				for _, elem := range arr {
					if opt, ok := elem.(map[string]any); ok {
						optCp := cloneMap(opt)
						if _, hasID := optCp["id"]; !hasID {
							optCp["id"] = store.NewUUIDv7()
						}
						if _, hasColor := optCp["color"]; !hasColor {
							optCp["color"] = "default"
						}
						norm = append(norm, optCp)
					}
				}
				cp["multi_select"] = norm
			}
		}
		out[name] = cp
	}
	return out
}

func shortPropID(name string) string {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, strings.TrimSpace(name))
	if clean == "" {
		return store.NewUUIDv7()[:8]
	}
	return "prop_" + strings.ToLower(clean)
}

func extractPageTitle(p Page) string {
	for _, raw := range p.Properties {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if inferPropertyType(m) == "title" {
			return plainTextFromAny(m["title"])
		}
	}
	return ""
}

func normalizeBlockPayload(blockType string, data map[string]any) map[string]any {
	cp := cloneMap(data)
	if cp == nil {
		cp = map[string]any{}
	}
	if rt, ok := cp["rich_text"]; ok {
		cp["rich_text"] = normalizeRichTextAny(rt)
	}
	if caption, ok := cp["caption"]; ok {
		cp["caption"] = normalizeRichTextAny(caption)
	}
	switch blockType {
	case "paragraph", "heading_1", "heading_2", "heading_3", "bulleted_list_item", "numbered_list_item", "toggle", "quote", "callout":
		if _, ok := cp["rich_text"]; !ok {
			cp["rich_text"] = []any{}
		}
		if _, ok := cp["color"]; !ok {
			cp["color"] = "default"
		}
	case "to_do":
		if _, ok := cp["rich_text"]; !ok {
			cp["rich_text"] = []any{}
		}
		if _, ok := cp["checked"]; !ok {
			cp["checked"] = false
		}
		if _, ok := cp["color"]; !ok {
			cp["color"] = "default"
		}
	case "code":
		if _, ok := cp["rich_text"]; !ok {
			cp["rich_text"] = []any{}
		}
		if _, ok := cp["language"]; !ok {
			cp["language"] = "plain text"
		}
	}
	// Do not retain nested "children" inside the stored block's data payload; children are persisted as separate blocks.
	delete(cp, "children")
	return cp
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch tv := v.(type) {
		case map[string]any:
			out[k] = cloneMap(tv)
		case []any:
			cpSlice := make([]any, len(tv))
			for i, elem := range tv {
				if em, ok := elem.(map[string]any); ok {
					cpSlice[i] = cloneMap(em)
				} else {
					cpSlice[i] = elem
				}
			}
			out[k] = cpSlice
		default:
			out[k] = v
		}
	}
	return out
}
