package smartsheet

// Account summarizes the organization account on a UserProfile.
type Account struct {
	ID   int64  `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
}

// UserProfile represents the authenticated user returned by GET /2.0/users/me.
type UserProfile struct {
	ID                   int64    `json:"id" yaml:"id"`
	Email                string   `json:"email" yaml:"email"`
	FirstName            string   `json:"firstName" yaml:"firstName"`
	LastName             string   `json:"lastName" yaml:"lastName"`
	Admin                bool     `json:"admin" yaml:"admin"`
	LicensedSheetCreator bool     `json:"licensedSheetCreator" yaml:"licensedSheetCreator"`
	GroupAdmin           bool     `json:"groupAdmin" yaml:"groupAdmin"`
	ResourceViewer       bool     `json:"resourceViewer" yaml:"resourceViewer"`
	Locale               string   `json:"locale,omitempty" yaml:"locale,omitempty"`
	TimeZone             string   `json:"timeZone,omitempty" yaml:"timeZone,omitempty"`
	Account              *Account `json:"account,omitempty" yaml:"account,omitempty"`
}

// UserRef is the compact author reference embedded in discussions and comments.
type UserRef struct {
	Email string `json:"email" yaml:"email"`
	Name  string `json:"name" yaml:"name"`
}

// Workspace represents a Smartsheet workspace.
type Workspace struct {
	ID          int64          `json:"id" yaml:"id"`
	Name        string         `json:"name" yaml:"name"`
	AccessLevel string         `json:"accessLevel" yaml:"accessLevel"`
	Permalink   string         `json:"permalink,omitempty" yaml:"permalink,omitempty"`
	Favorite    bool           `json:"favorite,omitempty" yaml:"favorite,omitempty"`
	Sheets      []SheetSummary `json:"sheets,omitempty" yaml:"sheets,omitempty"`
	Folders     []any          `json:"folders,omitempty" yaml:"folders,omitempty"`
	Reports     []any          `json:"reports,omitempty" yaml:"reports,omitempty"`
	Sights      []any          `json:"sights,omitempty" yaml:"sights,omitempty"`
	Templates   []any          `json:"templates,omitempty" yaml:"templates,omitempty"`
}

// WorkspaceSummary is the compact representation returned by GET /2.0/workspaces.
type WorkspaceSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	AccessLevel string `json:"accessLevel"`
	Permalink   string `json:"permalink,omitempty"`
}

// Column represents a column definition in a Smartsheet sheet.
type Column struct {
	ID          int64    `json:"id" yaml:"id"`
	Index       int      `json:"index" yaml:"index"`
	Title       string   `json:"title" yaml:"title"`
	Type        string   `json:"type" yaml:"type"`
	Primary     bool     `json:"primary,omitempty" yaml:"primary,omitempty"`
	Options     []string `json:"options,omitempty" yaml:"options,omitempty"`
	Symbol      string   `json:"symbol,omitempty" yaml:"symbol,omitempty"`
	SystemType  string   `json:"systemColumnType,omitempty" yaml:"systemColumnType,omitempty"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Width       int      `json:"width,omitempty" yaml:"width,omitempty"`
	Hidden      bool     `json:"hidden,omitempty" yaml:"hidden,omitempty"`
	Locked      bool     `json:"locked,omitempty" yaml:"locked,omitempty"`
	Validation  bool     `json:"validation" yaml:"validation"`
	Version     int      `json:"version" yaml:"version"`
}

// Hyperlink represents an optional hyperlink attached to a cell.
type Hyperlink struct {
	URL       string `json:"url,omitempty" yaml:"url,omitempty"`
	SheetID   int64  `json:"sheetId,omitempty" yaml:"sheetId,omitempty"`
	ReportID  int64  `json:"reportId,omitempty" yaml:"reportId,omitempty"`
	SightID   int64  `json:"sightId,omitempty" yaml:"sightId,omitempty"`
}

// Cell represents a single cell value within a row.
type Cell struct {
	ColumnID     int64      `json:"columnId" yaml:"columnId"`
	Value        any        `json:"value,omitempty" yaml:"value,omitempty"`
	DisplayValue string     `json:"displayValue,omitempty" yaml:"displayValue,omitempty"`
	Formula      string     `json:"formula,omitempty" yaml:"formula,omitempty"`
	Strict       *bool      `json:"strict,omitempty" yaml:"strict,omitempty"`
	Hyperlink    *Hyperlink `json:"hyperlink,omitempty" yaml:"hyperlink,omitempty"`
}

// Row represents a row inside a Smartsheet sheet.
type Row struct {
	ID         int64  `json:"id" yaml:"id"`
	SheetID    int64  `json:"sheetId,omitempty" yaml:"sheetId,omitempty"`
	RowNumber  int    `json:"rowNumber" yaml:"rowNumber"`
	ParentID   int64  `json:"parentId,omitempty" yaml:"parentId,omitempty"`
	SiblingID  int64  `json:"siblingId,omitempty" yaml:"siblingId,omitempty"`
	Expanded   bool   `json:"expanded" yaml:"expanded"`
	Locked     bool   `json:"locked,omitempty" yaml:"locked,omitempty"`
	LockedForUser bool `json:"lockedForUser,omitempty" yaml:"lockedForUser,omitempty"`
	AccessLevel string `json:"accessLevel,omitempty" yaml:"accessLevel,omitempty"`
	CreatedAt  string `json:"createdAt,omitempty" yaml:"createdAt,omitempty"`
	ModifiedAt string `json:"modifiedAt,omitempty" yaml:"modifiedAt,omitempty"`
	Cells      []Cell `json:"cells" yaml:"cells"`
}

// SheetSummary is the compact representation returned in GET /2.0/sheets and workspace sheets.
type SheetSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	AccessLevel string `json:"accessLevel"`
	Permalink   string `json:"permalink,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	ModifiedAt  string `json:"modifiedAt,omitempty"`
	Version     int    `json:"version,omitempty"`
	WorkspaceID int64  `json:"workspaceId,omitempty"`
}

// Sheet represents a full Smartsheet sheet with columns, rows, and optional discussions.
type Sheet struct {
	ID                       int64          `json:"id" yaml:"id"`
	Name                     string         `json:"name" yaml:"name"`
	WorkspaceID              int64          `json:"workspaceId,omitempty" yaml:"workspaceId,omitempty"`
	Version                  int            `json:"version" yaml:"version"`
	TotalRowCount            int            `json:"totalRowCount" yaml:"totalRowCount"`
	AccessLevel              string         `json:"accessLevel" yaml:"accessLevel"`
	EffectiveAttachmentOpts  []string       `json:"effectiveAttachmentOptions,omitempty" yaml:"effectiveAttachmentOptions,omitempty"`
	GanttEnabled             bool           `json:"ganttEnabled" yaml:"ganttEnabled"`
	DependenciesEnabled      bool           `json:"dependenciesEnabled" yaml:"dependenciesEnabled"`
	ResourceManagementEnabled bool          `json:"resourceManagementEnabled" yaml:"resourceManagementEnabled"`
	CellImageUploadEnabled   bool           `json:"cellImageUploadEnabled" yaml:"cellImageUploadEnabled"`
	Permalink                string         `json:"permalink,omitempty" yaml:"permalink,omitempty"`
	CreatedAt                string         `json:"createdAt,omitempty" yaml:"createdAt,omitempty"`
	ModifiedAt               string         `json:"modifiedAt,omitempty" yaml:"modifiedAt,omitempty"`
	UserSettings             map[string]any `json:"userSettings,omitempty" yaml:"userSettings,omitempty"`
	ProjectSettings          map[string]any `json:"projectSettings,omitempty" yaml:"projectSettings,omitempty"`
	Columns                  []Column       `json:"columns" yaml:"columns"`
	Rows                     []Row          `json:"rows" yaml:"rows"`
	Discussions              []Discussion   `json:"discussions,omitempty" yaml:"discussions,omitempty"`
}

// Comment represents an individual comment inside a Smartsheet discussion.
type Comment struct {
	ID           int64   `json:"id" yaml:"id"`
	Text         string  `json:"text" yaml:"text"`
	CreatedBy    UserRef `json:"createdBy" yaml:"createdBy"`
	CreatedAt    string  `json:"createdAt" yaml:"createdAt"`
	ModifiedAt   string  `json:"modifiedAt" yaml:"modifiedAt"`
	DiscussionID int64   `json:"discussionId,omitempty" yaml:"discussionId,omitempty"`
}

// Discussion represents a discussion thread attached to a sheet or row.
type Discussion struct {
	ID                int64     `json:"id" yaml:"id"`
	Title             string    `json:"title,omitempty" yaml:"title,omitempty"`
	ParentID          int64     `json:"parentId" yaml:"parentId"`
	ParentType        string    `json:"parentType" yaml:"parentType"`
	AccessLevel       string    `json:"accessLevel" yaml:"accessLevel"`
	CreatedBy         UserRef   `json:"createdBy" yaml:"createdBy"`
	LastCommentedAt   string    `json:"lastCommentedAt,omitempty" yaml:"lastCommentedAt,omitempty"`
	LastCommentedUser *UserRef  `json:"lastCommentedUser,omitempty" yaml:"lastCommentedUser,omitempty"`
	CommentCount      int       `json:"commentCount" yaml:"commentCount"`
	Comments          []Comment `json:"comments,omitempty" yaml:"comments,omitempty"`
	ReadOnly          bool      `json:"readOnly" yaml:"readOnly"`
}

// WebhookSubscope restricts a sheet webhook to specific column IDs.
type WebhookSubscope struct {
	ColumnIDs []int64 `json:"columnIds,omitempty" yaml:"columnIds,omitempty"`
}

// Webhook represents a Smartsheet webhook subscription.
type Webhook struct {
	ID              int64            `json:"id" yaml:"id"`
	Name            string           `json:"name" yaml:"name"`
	CallbackURL     string           `json:"callbackUrl" yaml:"callbackUrl"`
	Scope           string           `json:"scope" yaml:"scope"`
	ScopeObjectID   int64            `json:"scopeObjectId" yaml:"scopeObjectId"`
	Subscope        *WebhookSubscope `json:"subscope,omitempty" yaml:"subscope,omitempty"`
	Events          []string         `json:"events" yaml:"events"`
	Version         int              `json:"version" yaml:"version"`
	Enabled         bool             `json:"enabled" yaml:"enabled"`
	Status          string           `json:"status" yaml:"status"`
	SharedSecret    string           `json:"sharedSecret,omitempty" yaml:"sharedSecret,omitempty"`
	DisabledDetails string           `json:"disabledDetails,omitempty" yaml:"disabledDetails,omitempty"`
	CreatedAt       string           `json:"createdAt,omitempty" yaml:"createdAt,omitempty"`
	ModifiedAt      string           `json:"modifiedAt,omitempty" yaml:"modifiedAt,omitempty"`
}

// WebhookEvent represents a single change event inside a webhook callback payload.
type WebhookEvent struct {
	ObjectType string `json:"objectType"`
	EventType  string `json:"eventType"`
	ID         int64  `json:"id"`
	RowID      int64  `json:"rowId,omitempty"`
	ColumnID   int64  `json:"columnId,omitempty"`
	UserID     int64  `json:"userId"`
	Timestamp  string `json:"timestamp"`
}

// WebhookCallbackPayload is the JSON body delivered to a verified Smartsheet webhook callbackUrl.
type WebhookCallbackPayload struct {
	Nonce         string         `json:"nonce"`
	Timestamp     string         `json:"timestamp"`
	WebhookID     int64          `json:"webhookId"`
	Scope         string         `json:"scope"`
	ScopeObjectID int64          `json:"scopeObjectId"`
	Events        []WebhookEvent `json:"events"`
}

// IndexResult is the standard Smartsheet REST API 2.0 paginated list envelope.
type IndexResult struct {
	PageNumber int `json:"pageNumber"`
	PageSize   int `json:"pageSize"`
	TotalPages int `json:"totalPages"`
	TotalCount int `json:"totalCount"`
	Data       any `json:"data"`
}

// Result is the standard Smartsheet REST API 2.0 mutation envelope.
type Result struct {
	Message    string `json:"message"`
	ResultCode int    `json:"resultCode"`
	Result     any    `json:"result,omitempty"`
	Version    int    `json:"version,omitempty"`
}

// ErrorResponse is the standard Smartsheet REST API 2.0 error envelope.
type ErrorResponse struct {
	ErrorCode int    `json:"errorCode"`
	Message   string `json:"message"`
	RefID     string `json:"refId"`
}

// Stored persistence wrappers.

type storedSheet struct {
	Sheet Sheet `json:"sheet"`
}

type storedRow struct {
	SheetID int64 `json:"sheetId"`
	Row     Row   `json:"row"`
}

type storedDiscussion struct {
	SheetID    int64      `json:"sheetId"`
	Order      int64      `json:"order"`
	Discussion Discussion `json:"discussion"`
}
