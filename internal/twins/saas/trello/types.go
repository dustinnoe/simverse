package trello

const (
	// DefaultAPIKey is the built-in Trello API key accepted by the twin.
	DefaultAPIKey = "simverse_trello_api_key"
	// DefaultAPIToken is the built-in Trello API token accepted by the twin.
	DefaultAPIToken = "ATTA_simverse_trello_token"
	// DefaultAPISecret is the built-in OAuth/API secret used to sign X-Trello-Webhook payloads.
	DefaultAPISecret = "simverse_trello_api_secret"

	// DefaultMemberID is the built-in member ID returned for GET /1/members/me.
	DefaultMemberID = "5f0000000000000000000001"
	// DefaultMemberUsername is the built-in member username.
	DefaultMemberUsername = "simverse"
	// DefaultMemberFullName is the built-in member display name.
	DefaultMemberFullName = "Simverse User"
	// DefaultMemberInitials are the built-in member initials.
	DefaultMemberInitials = "SU"
	// DefaultMemberEmail is the built-in member email.
	DefaultMemberEmail = "simverse@example.com"

	kindMember    = "member"
	kindBoard     = "board"
	kindList      = "list"
	kindCard      = "card"
	kindLabel     = "label"
	kindChecklist = "checklist"
	kindAction    = "action"
	kindWebhook   = "webhook"

	posStep = 16384.0
)

// Member represents a Trello member resource.
type Member struct {
	ID         string   `json:"id" yaml:"id"`
	Username   string   `json:"username" yaml:"username"`
	FullName   string   `json:"fullName" yaml:"fullName"`
	Initials   string   `json:"initials" yaml:"initials"`
	Email      string   `json:"email,omitempty" yaml:"email,omitempty"`
	AvatarURL  string   `json:"avatarUrl,omitempty" yaml:"avatarUrl,omitempty"`
	URL        string   `json:"url" yaml:"url"`
	MemberType string   `json:"memberType" yaml:"memberType"`
	IDBoards   []string `json:"idBoards" yaml:"idBoards"`
	Confirmed  bool     `json:"confirmed" yaml:"confirmed"`
}

// Board represents a Trello board resource.
type Board struct {
	ID               string            `json:"id" yaml:"id"`
	Name             string            `json:"name" yaml:"name"`
	Desc             string            `json:"desc" yaml:"desc"`
	Closed           bool              `json:"closed" yaml:"closed"`
	IDOrganization   string            `json:"idOrganization,omitempty" yaml:"idOrganization,omitempty"`
	Pinned           bool              `json:"pinned" yaml:"pinned"`
	Starred          bool              `json:"starred" yaml:"starred"`
	URL              string            `json:"url" yaml:"url"`
	ShortURL         string            `json:"shortUrl" yaml:"shortUrl"`
	ShortLink        string            `json:"shortLink" yaml:"shortLink"`
	Prefs            map[string]any    `json:"prefs,omitempty" yaml:"prefs,omitempty"`
	LabelNames       map[string]string `json:"labelNames,omitempty" yaml:"labelNames,omitempty"`
	DateLastActivity string            `json:"dateLastActivity,omitempty" yaml:"dateLastActivity,omitempty"`
}

type storedBoard struct {
	Board           Board    `json:"board"`
	NextCardShortID int      `json:"nextCardShortId"`
	IDMembers       []string `json:"idMembers,omitempty"`
}

// Label represents a Trello board label.
type Label struct {
	ID      string `json:"id" yaml:"id"`
	IDBoard string `json:"idBoard" yaml:"idBoard"`
	Name    string `json:"name" yaml:"name"`
	Color   string `json:"color" yaml:"color"`
	Uses    int    `json:"uses,omitempty" yaml:"uses,omitempty"`
}

// List represents a Trello list within a board.
type List struct {
	ID         string  `json:"id" yaml:"id"`
	Name       string  `json:"name" yaml:"name"`
	Closed     bool    `json:"closed" yaml:"closed"`
	IDBoard    string  `json:"idBoard" yaml:"idBoard"`
	Pos        float64 `json:"pos" yaml:"pos"`
	Subscribed bool    `json:"subscribed" yaml:"subscribed"`
}

// CardBadges summarizes comments, checklist progress, and description status on a card.
type CardBadges struct {
	Comments          int  `json:"comments"`
	CheckItems        int  `json:"checkItems"`
	CheckItemsChecked int  `json:"checkItemsChecked"`
	Attachments       int  `json:"attachments"`
	Description       bool `json:"description"`
	DueComplete       bool `json:"dueComplete"`
}

// Card represents a Trello card within a list and board.
type Card struct {
	ID               string     `json:"id" yaml:"id"`
	Name             string     `json:"name" yaml:"name"`
	Desc             string     `json:"desc" yaml:"desc"`
	Closed           bool       `json:"closed" yaml:"closed"`
	IDBoard          string     `json:"idBoard" yaml:"idBoard"`
	IDList           string     `json:"idList" yaml:"idList"`
	IDShort          int        `json:"idShort" yaml:"idShort"`
	Pos              float64    `json:"pos" yaml:"pos"`
	Due              *string    `json:"due" yaml:"due"`
	DueComplete      bool       `json:"dueComplete" yaml:"dueComplete"`
	IDMembers        []string   `json:"idMembers" yaml:"idMembers"`
	IDLabels         []string   `json:"idLabels" yaml:"idLabels"`
	Labels           []Label    `json:"labels" yaml:"-"`
	IDChecklists     []string   `json:"idChecklists" yaml:"idChecklists"`
	ShortLink        string     `json:"shortLink" yaml:"shortLink"`
	URL              string     `json:"url" yaml:"url"`
	ShortURL         string     `json:"shortUrl" yaml:"shortUrl"`
	DateLastActivity string     `json:"dateLastActivity" yaml:"dateLastActivity"`
	Badges           CardBadges `json:"badges" yaml:"-"`
}

// CheckItem represents a single item in a card checklist.
type CheckItem struct {
	ID          string  `json:"id" yaml:"id"`
	Name        string  `json:"name" yaml:"name"`
	State       string  `json:"state" yaml:"state"`
	IDChecklist string  `json:"idChecklist" yaml:"idChecklist"`
	Pos         float64 `json:"pos" yaml:"pos"`
}

// Checklist represents a checklist attached to a card.
type Checklist struct {
	ID         string      `json:"id" yaml:"id"`
	Name       string      `json:"name" yaml:"name"`
	IDBoard    string      `json:"idBoard" yaml:"idBoard"`
	IDCard     string      `json:"idCard" yaml:"idCard"`
	Pos        float64     `json:"pos" yaml:"pos"`
	CheckItems []CheckItem `json:"checkItems" yaml:"checkItems"`
}

// ActionMemberCreator is the embedded author summary on a Trello action.
type ActionMemberCreator struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	FullName  string `json:"fullName"`
	Initials  string `json:"initials"`
	AvatarURL string `json:"avatarUrl,omitempty"`
}

// Action represents a Trello activity log entry (comments, card moves, updates, etc.).
type Action struct {
	ID              string               `json:"id" yaml:"id"`
	IDMemberCreator string               `json:"idMemberCreator" yaml:"idMemberCreator"`
	Type            string               `json:"type" yaml:"type"`
	Date            string               `json:"date" yaml:"date"`
	Data            map[string]any       `json:"data" yaml:"data"`
	MemberCreator   *ActionMemberCreator `json:"memberCreator,omitempty" yaml:"memberCreator,omitempty"`
}

type storedAction struct {
	Action  Action `json:"action"`
	CardID  string `json:"cardId,omitempty"`
	BoardID string `json:"boardId,omitempty"`
	ListID  string `json:"listId,omitempty"`
	Seq     int64  `json:"seq"`
}

// Webhook represents a Trello webhook subscription watching a model.
type Webhook struct {
	ID                  string `json:"id" yaml:"id"`
	Description         string `json:"description" yaml:"description"`
	IDModel             string `json:"idModel" yaml:"idModel"`
	CallbackURL         string `json:"callbackURL" yaml:"callbackURL"`
	Active              bool   `json:"active" yaml:"active"`
	ConsecutiveFailures int    `json:"consecutiveFailures" yaml:"consecutiveFailures"`
	FirstConsecutiveErr string `json:"firstConsecutiveFailDate,omitempty" yaml:"firstConsecutiveFailDate,omitempty"`
}

type storedWebhook struct {
	Webhook Webhook `json:"webhook"`
	APIKey  string  `json:"apiKey,omitempty"`
	Token   string  `json:"token,omitempty"`
	Secret  string  `json:"secret,omitempty"`
}
