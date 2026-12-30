package monday

// Account represents a Monday.com account summary returned by me.account.
type Account struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
	Slug string `json:"slug" yaml:"slug"`
}

// User represents the authenticated Monday.com user returned by the me query.
type User struct {
	ID        string  `json:"id" yaml:"id"`
	Name      string  `json:"name" yaml:"name"`
	Email     string  `json:"email" yaml:"email"`
	Title     string  `json:"title,omitempty" yaml:"title,omitempty"`
	IsAdmin   bool    `json:"is_admin" yaml:"is_admin"`
	Enabled   bool    `json:"enabled" yaml:"enabled"`
	Account   Account `json:"account" yaml:"account"`
	CreatedAt string  `json:"created_at" yaml:"created_at"`
}

// Workspace represents a Monday.com workspace.
type Workspace struct {
	ID          string `json:"id" yaml:"id"`
	Name        string `json:"name" yaml:"name"`
	Kind        string `json:"kind" yaml:"kind"` // "open" | "closed"
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	State       string `json:"state" yaml:"state"` // "active" | "archived" | "deleted"
	CreatedAt   string `json:"created_at" yaml:"created_at"`
}

// Column represents a column schema definition on a Monday.com board.
type Column struct {
	ID          string `json:"id" yaml:"id"`
	Title       string `json:"title" yaml:"title"`
	Type        string `json:"type" yaml:"type"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	SettingsStr string `json:"settings_str" yaml:"settings_str"`
	Archived    bool   `json:"archived" yaml:"archived"`
	Width       int    `json:"width,omitempty" yaml:"width,omitempty"`
}

// Group represents a horizontal item group on a Monday.com board.
type Group struct {
	ID       string `json:"id" yaml:"id"`
	Title    string `json:"title" yaml:"title"`
	Color    string `json:"color" yaml:"color"`
	Position string `json:"position" yaml:"position"`
	Archived bool   `json:"archived" yaml:"archived"`
	Deleted  bool   `json:"deleted" yaml:"deleted"`
}

// Board represents a Monday.com board containing columns, groups, and items.
type Board struct {
	ID              string   `json:"id" yaml:"id"`
	Name            string   `json:"name" yaml:"name"`
	Description     string   `json:"description,omitempty" yaml:"description,omitempty"`
	BoardKind       string   `json:"board_kind" yaml:"board_kind"` // "public" | "private" | "share"
	State           string   `json:"state" yaml:"state"`           // "active" | "archived" | "deleted"
	WorkspaceID     string   `json:"workspace_id,omitempty" yaml:"workspace_id,omitempty"`
	ItemTerminology string   `json:"item_terminology" yaml:"item_terminology"`
	Columns         []Column `json:"columns" yaml:"columns"`
	Groups          []Group  `json:"groups" yaml:"groups"`
	UpdatedAt       string   `json:"updated_at" yaml:"updated_at"`
}

// ColumnValue represents a single column's value on a Monday.com item.
type ColumnValue struct {
	ID    string `json:"id" yaml:"id"`
	Type  string `json:"type" yaml:"type"`
	Text  string `json:"text" yaml:"text"`
	Value string `json:"value" yaml:"value"` // JSON-encoded value string, empty rendered as null
}

// Item represents a row/item inside a Monday.com board group.
type Item struct {
	ID           string                 `json:"id" yaml:"id"`
	Name         string                 `json:"name" yaml:"name"`
	BoardID      string                 `json:"board_id" yaml:"board_id"`
	GroupID      string                 `json:"group_id" yaml:"group_id"`
	State        string                 `json:"state" yaml:"state"` // "active" | "archived" | "deleted"
	ColumnValues map[string]ColumnValue `json:"column_values" yaml:"column_values"`
	CreatorID    string                 `json:"creator_id" yaml:"creator_id"`
	CreatedAt    string                 `json:"created_at" yaml:"created_at"`
	UpdatedAt    string                 `json:"updated_at" yaml:"updated_at"`
}

// Update represents a comment/update posted to a Monday.com item.
type Update struct {
	ID        string `json:"id" yaml:"id"`
	ItemID    string `json:"item_id" yaml:"item_id"`
	Body      string `json:"body" yaml:"body"`
	TextBody  string `json:"text_body" yaml:"text_body"`
	CreatorID string `json:"creator_id" yaml:"creator_id"`
	CreatedAt string `json:"created_at" yaml:"created_at"`
	UpdatedAt string `json:"updated_at" yaml:"updated_at"`
}

// Webhook represents a board-scoped Monday.com webhook subscription.
type Webhook struct {
	ID            string `json:"id" yaml:"id"`
	BoardID       string `json:"board_id" yaml:"board_id"`
	Event         string `json:"event" yaml:"event"`
	URL           string `json:"url" yaml:"url"`
	Config        string `json:"config,omitempty" yaml:"config,omitempty"`
	SigningSecret string `json:"signing_secret,omitempty" yaml:"signing_secret,omitempty"`
	CreatedAt     string `json:"created_at" yaml:"created_at"`
}

type seqState struct {
	Next int64 `json:"next"`
}
