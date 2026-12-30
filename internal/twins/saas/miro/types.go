package miro

// ErrorResponse is the standard Miro REST API v2 error envelope.
type ErrorResponse struct {
	Status  int            `json:"status"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Type    string         `json:"type"`
	Context map[string]any `json:"context,omitempty"`
}

// Links holds hypermedia links returned by Miro REST API v2 resources and lists.
type Links struct {
	Self string `json:"self,omitempty"`
	Next string `json:"next,omitempty"`
	Prev string `json:"prev,omitempty"`
}

// UserRef is a compact Miro user reference.
type UserRef struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Type string `json:"type"`
}

// TeamRef is a compact Miro team reference.
type TeamRef struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Type string `json:"type"`
}

// PermissionsPolicy controls board editing and copying permissions.
type PermissionsPolicy struct {
	CollaborationToolsStartAccess string `json:"collaborationToolsStartAccess,omitempty"`
	CopyAccess                    string `json:"copyAccess,omitempty"`
	SharingAccess                 string `json:"sharingAccess,omitempty"`
}

// SharingPolicy controls board sharing and public/team access levels.
type SharingPolicy struct {
	Access                            string `json:"access,omitempty"`
	InviteToAccountAndBoardLinkAccess string `json:"inviteToAccountAndBoardLinkAccess,omitempty"`
	OrganizationAccess                string `json:"organizationAccess,omitempty"`
	TeamAccess                        string `json:"teamAccess,omitempty"`
}

// BoardPolicy groups permissions and sharing policies for a board.
type BoardPolicy struct {
	PermissionsPolicy *PermissionsPolicy `json:"permissionsPolicy,omitempty"`
	SharingPolicy     *SharingPolicy     `json:"sharingPolicy,omitempty"`
}

// BoardMember represents a user's membership and role on a Miro board.
type BoardMember struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
	Role  string `json:"role"`
	Type  string `json:"type"`
	Links *Links `json:"links,omitempty"`
}

// Board represents a Miro board resource in REST API v2.
type Board struct {
	ID                    string       `json:"id"`
	Type                  string       `json:"type"`
	Name                  string       `json:"name"`
	Description           string       `json:"description"`
	Team                  *TeamRef     `json:"team,omitempty"`
	Owner                 *UserRef     `json:"owner,omitempty"`
	CurrentUserMembership *BoardMember `json:"currentUserMembership,omitempty"`
	Policy                *BoardPolicy `json:"policy,omitempty"`
	ViewLink              string       `json:"viewLink,omitempty"`
	CreatedAt             string       `json:"createdAt"`
	ModifiedAt            string       `json:"modifiedAt"`
	CreatedBy             *UserRef     `json:"createdBy,omitempty"`
	ModifiedBy            *UserRef     `json:"modifiedBy,omitempty"`
	Links                 *Links       `json:"links,omitempty"`
}

// Position represents a 2D coordinate on a Miro board canvas or inside a parent frame.
type Position struct {
	X          float64 `json:"x"`
	Y          float64 `json:"y"`
	Origin     string  `json:"origin,omitempty"`
	RelativeTo string  `json:"relativeTo,omitempty"`
}

// Geometry represents item dimensions and rotation.
type Geometry struct {
	Width    float64 `json:"width,omitempty"`
	Height   float64 `json:"height,omitempty"`
	Rotation float64 `json:"rotation,omitempty"`
}

// ParentRef references a parent container item (such as a frame).
type ParentRef struct {
	ID    string `json:"id"`
	Links *Links `json:"links,omitempty"`
}

// Item represents a Miro board item (sticky_note, card, shape, frame, etc.).
type Item struct {
	ID         string         `json:"id"`
	Type       string         `json:"type"`
	Data       map[string]any `json:"data,omitempty"`
	Style      map[string]any `json:"style,omitempty"`
	Position   *Position      `json:"position,omitempty"`
	Geometry   *Geometry      `json:"geometry,omitempty"`
	Parent     *ParentRef     `json:"parent,omitempty"`
	CreatedAt  string         `json:"createdAt"`
	ModifiedAt string         `json:"modifiedAt"`
	CreatedBy  *UserRef       `json:"createdBy,omitempty"`
	ModifiedBy *UserRef       `json:"modifiedBy,omitempty"`
	Links      *Links         `json:"links,omitempty"`
}

// ConnectorEnd describes one endpoint of a connector attached to a board item.
type ConnectorEnd struct {
	ID       string    `json:"id"`
	Position *Position `json:"position,omitempty"`
	SnapTo   string    `json:"snapTo,omitempty"`
	Links    *Links    `json:"links,omitempty"`
}

// ConnectorCaption represents text attached along a connector line.
type ConnectorCaption struct {
	Content           string `json:"content"`
	Position          string `json:"position,omitempty"`
	TextAlignVertical string `json:"textAlignVertical,omitempty"`
}

// Connector represents a Miro connector joining two board items.
type Connector struct {
	ID          string             `json:"id"`
	Type        string             `json:"type"`
	StartItem   *ConnectorEnd      `json:"startItem,omitempty"`
	EndItem     *ConnectorEnd      `json:"endItem,omitempty"`
	Shape       string             `json:"shape,omitempty"`
	Captions    []ConnectorCaption `json:"captions,omitempty"`
	Style       map[string]any     `json:"style,omitempty"`
	IsSupported bool               `json:"isSupported"`
	CreatedAt   string             `json:"createdAt"`
	ModifiedAt  string             `json:"modifiedAt"`
	CreatedBy   *UserRef           `json:"createdBy,omitempty"`
	ModifiedBy  *UserRef           `json:"modifiedBy,omitempty"`
	Links       *Links             `json:"links,omitempty"`
}

// InvitationError describes a failed board invitation entry.
type InvitationError struct {
	Email  string `json:"email"`
	Reason string `json:"reason"`
}

// InvitationResult is returned by POST /v2/boards/{board_id}/members.
type InvitationResult struct {
	Successful []string          `json:"successful"`
	Failed     []InvitationError `json:"failed"`
	Members    []BoardMember     `json:"members,omitempty"`
}

// WebhookSubscription stores an outbound webhook subscription for a Miro board.
type WebhookSubscription struct {
	ID          string   `json:"id"`
	BoardID     string   `json:"boardId,omitempty"`
	CallbackURL string   `json:"callbackUrl"`
	Secret      string   `json:"secret,omitempty"`
	Status      string   `json:"status"`
	Events      []string `json:"events,omitempty"`
	Type        string   `json:"type"`
	CreatedAt   string   `json:"createdAt"`
	ModifiedAt  string   `json:"modifiedAt"`
}

// storedBoard wraps Board with internal ordering metadata.
type storedBoard struct {
	Board Board `json:"board"`
	Order int64 `json:"order"`
}

// storedItem wraps Item with board scoping and ordering metadata.
type storedItem struct {
	BoardID string `json:"board_id"`
	Item    Item   `json:"item"`
	Order   int64  `json:"order"`
}

// storedConnector wraps Connector with board scoping and ordering metadata.
type storedConnector struct {
	BoardID   string    `json:"board_id"`
	Connector Connector `json:"connector"`
	Order     int64     `json:"order"`
}

// storedMember wraps BoardMember with board scoping and ordering metadata.
type storedMember struct {
	BoardID string      `json:"board_id"`
	Member  BoardMember `json:"member"`
	Order   int64       `json:"order"`
}
