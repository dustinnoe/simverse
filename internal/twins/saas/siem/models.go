package siem

import "time"

const (
	// DefaultHECToken is the built-in Splunk HTTP Event Collector (HEC) token.
	DefaultHECToken = "simverse-hec-token"

	// DefaultBearerToken is the built-in Bearer token for Management, Search, and REST APIs.
	DefaultBearerToken = "simverse-siem-token"

	// DefaultBasicUser is the built-in HTTP Basic Auth username for Management, Search, and REST APIs.
	DefaultBasicUser = "admin"

	// DefaultBasicPassword is the built-in HTTP Basic Auth password for Management, Search, and REST APIs.
	DefaultBasicPassword = "simverse"

	// AuthKindHEC identifies Splunk HEC tokens accepted via "Authorization: Splunk <token>".
	AuthKindHEC = "hec"

	// DefaultHECIndex is the default index for events ingested via HEC when none is specified.
	DefaultHECIndex = "main"

	// TelemetryIndex is the target index for live core.TelemetryBus events.
	TelemetryIndex = "simverse"
)

const (
	kindEvent       = "event"
	kindSearchJob   = "search_job"
	kindSavedSearch = "saved_search"
	kindAlert       = "alert"
	kindIndex       = "index"
	kindMeta        = "meta"
)

// Event represents an ingested log or telemetry event stored in the SIEM twin.
type Event struct {
	ID         string         `json:"id"`
	Time       float64        `json:"time"`
	Timestamp  string         `json:"_time"`
	Index      string         `json:"index"`
	Host       string         `json:"host"`
	Source     string         `json:"source"`
	Sourcetype string         `json:"sourcetype"`
	Category   string         `json:"category,omitempty"`
	Severity   string         `json:"severity,omitempty"`
	Protocol   string         `json:"protocol,omitempty"`
	Raw        string         `json:"_raw"`
	Event      any            `json:"event,omitempty"`
	Fields     map[string]any `json:"fields,omitempty"`
	Seq        uint64         `json:"seq,omitempty"`
}

// SearchResult represents a single row returned by Splunk Search API endpoints.
type SearchResult map[string]any

// SearchJob represents a persisted Splunk search job created via POST /services/search/jobs.
type SearchJob struct {
	SID           string         `json:"sid"`
	Search        string         `json:"search"`
	EarliestTime  string         `json:"earliest_time,omitempty"`
	LatestTime    string         `json:"latest_time,omitempty"`
	DispatchState string         `json:"dispatchState"`
	IsDone        bool           `json:"isDone"`
	IsFailed      bool           `json:"isFailed"`
	EventCount    int            `json:"eventCount"`
	ResultCount   int            `json:"resultCount"`
	ScanCount     int            `json:"scanCount"`
	RunDuration   float64        `json:"runDuration"`
	CreatedAt     string         `json:"created_at"`
	Results       []SearchResult `json:"results,omitempty"`
}

// SavedSearch represents a persisted Splunk saved search / detection rule.
type SavedSearch struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Search       string `json:"search"`
	Description  string `json:"description,omitempty"`
	CronSchedule string `json:"cron_schedule,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Enabled      bool   `json:"enabled"`
	Disabled     bool   `json:"disabled"`
	AlertTrack   bool   `json:"alert.track"`
	Actions      string `json:"actions,omitempty"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// Alert represents a security or operational detection alert managed via /api/v1/alerts.
type Alert struct {
	ID             string         `json:"id"`
	Title          string         `json:"title"`
	Description    string         `json:"description,omitempty"`
	RuleID         string         `json:"rule_id,omitempty"`
	RuleName       string         `json:"rule_name,omitempty"`
	Search         string         `json:"search,omitempty"`
	Severity       string         `json:"severity"`
	Status         string         `json:"status"` // open | acknowledged | closed
	Source         string         `json:"source,omitempty"`
	Index          string         `json:"index,omitempty"`
	Host           string         `json:"host,omitempty"`
	EventID        string         `json:"event_id,omitempty"`
	Message        string         `json:"message,omitempty"`
	Note           string         `json:"note,omitempty"`
	Resolution     string         `json:"resolution,omitempty"`
	AcknowledgedBy string         `json:"acknowledged_by,omitempty"`
	AcknowledgedAt string         `json:"acknowledged_at,omitempty"`
	ClosedBy       string         `json:"closed_by,omitempty"`
	ClosedAt       string         `json:"closed_at,omitempty"`
	Fields         map[string]any `json:"fields,omitempty"`
	CreatedAt      string         `json:"created_at"`
	UpdatedAt      string         `json:"updated_at"`
}

// IndexInfo summarizes an index returned by GET /api/v1/indexes.
type IndexInfo struct {
	Name         string `json:"name"`
	EventCount   int    `json:"event_count"`
	EarliestTime string `json:"earliest_time,omitempty"`
	LatestTime   string `json:"latest_time,omitempty"`
}

type indexRecord struct {
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

type twinMeta struct {
	EventSeq uint64 `json:"event_seq"`
	JobSeq   uint64 `json:"job_seq"`
	AckSeq   uint64 `json:"ack_seq"`
}

type splunkMessage struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type splunkErrorEnvelope struct {
	Messages []splunkMessage `json:"messages"`
}

type hecResponse struct {
	Text           string  `json:"text"`
	Code           int     `json:"code"`
	AckID          *uint64 `json:"ackId,omitempty"`
	EventsIngested int     `json:"events_ingested,omitempty"`
}

func formatEpoch(t time.Time) float64 {
	return float64(t.UTC().UnixNano()) / 1e9
}

func timeFromEpoch(sec float64) time.Time {
	if sec <= 0 {
		return time.Now().UTC()
	}
	whole := int64(sec)
	nanos := int64((sec - float64(whole)) * 1e9)
	return time.Unix(whole, nanos).UTC()
}
