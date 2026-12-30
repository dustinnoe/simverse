package greenhouse

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// DefaultAPIKey is the built-in Greenhouse Harvest API v1 key used for HTTP Basic Auth
// (<api_key>: with an empty password).
const DefaultAPIKey = "simverse_greenhouse_harvest_key"

// Repository record kinds stored in store.RecordRepository("greenhouse").
const (
	kindCounters           = "counters"
	kindJob                = "job"
	kindJobStage           = "job_stage"
	kindCandidate          = "candidate"
	kindActivityNote       = "activity_note"
	kindApplication        = "application"
	kindOffer              = "offer"
	kindScheduledInterview = "scheduled_interview"
	kindScorecard          = "scorecard"
	kindWebhook            = "webhook"
	kindAuditLog           = "audit_log"
)

// Counters tracks monotonically increasing integer IDs for Greenhouse Harvest resources.
type Counters struct {
	NextJobID                int64 `json:"next_job_id"`
	NextStageID              int64 `json:"next_stage_id"`
	NextOpeningID            int64 `json:"next_opening_id"`
	NextCandidateID          int64 `json:"next_candidate_id"`
	NextNoteID               int64 `json:"next_note_id"`
	NextApplicationID        int64 `json:"next_application_id"`
	NextOfferID              int64 `json:"next_offer_id"`
	NextScheduledInterviewID int64 `json:"next_scheduled_interview_id"`
	NextScorecardID          int64 `json:"next_scorecard_id"`
	NextWebhookID            int64 `json:"next_webhook_id"`
}

func defaultCounters() Counters {
	return Counters{
		NextJobID:                1001,
		NextStageID:              2001,
		NextOpeningID:            3001,
		NextCandidateID:          4001,
		NextNoteID:               5001,
		NextApplicationID:        6001,
		NextOfferID:              7001,
		NextScheduledInterviewID: 8001,
		NextScorecardID:          9001,
		NextWebhookID:            10001,
	}
}

// IDName is the standard Greenhouse reference object ({id, name}).
type IDName struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// TypedValue represents a Greenhouse candidate contact field (email, phone, address, website, social media).
type TypedValue struct {
	Value string `json:"value"`
	Type  string `json:"type,omitempty"`
}

// UserRef identifies a Greenhouse user (recruiter, coordinator, organizer, interviewer).
type UserRef struct {
	ID         int64  `json:"id"`
	FirstName  string `json:"first_name,omitempty"`
	LastName   string `json:"last_name,omitempty"`
	Name       string `json:"name,omitempty"`
	EmployeeID string `json:"employee_id,omitempty"`
	Email      string `json:"email,omitempty"`
}

// Attachment represents a file attached to a candidate or application.
type Attachment struct {
	Filename  string `json:"filename"`
	URL       string `json:"url"`
	Type      string `json:"type"`
	CreatedAt string `json:"created_at,omitempty"`
}

// LocationRef represents an application's candidate location.
type LocationRef struct {
	Address string `json:"address"`
}

// RejectionRef identifies a Greenhouse rejection reason.
type RejectionRef struct {
	ID   int64   `json:"id"`
	Name string  `json:"name"`
	Type *IDName `json:"type,omitempty"`
}

// Answer represents a candidate's response to a job post question.
type Answer struct {
	Question string `json:"question"`
	Answer   string `json:"answer"`
}

// JobOpening represents a single headcount opening on a Greenhouse job.
type JobOpening struct {
	ID          int64   `json:"id"`
	OpeningID   string  `json:"opening_id,omitempty"`
	Status      string  `json:"status"` // open, closed
	OpenedAt    string  `json:"opened_at,omitempty"`
	ClosedAt    *string `json:"closed_at"`
	Application *int64  `json:"application_id"`
}

// Job models a Greenhouse Harvest API v1 job requisition.
type Job struct {
	ID                int64          `json:"id"`
	Name              string         `json:"name"`
	RequisitionID     string         `json:"requisition_id,omitempty"`
	Notes             string         `json:"notes,omitempty"`
	Confidential      bool           `json:"confidential"`
	Status            string         `json:"status"` // open, closed, draft
	CreatedAt         string         `json:"created_at"`
	OpenedAt          *string        `json:"opened_at"`
	ClosedAt          *string        `json:"closed_at"`
	UpdatedAt         string         `json:"updated_at"`
	IsTemplate        bool           `json:"is_template"`
	CopiedFromID      *int64         `json:"copied_from_id"`
	Departments       []IDName       `json:"departments"`
	Offices           []IDName       `json:"offices"`
	Openings          []JobOpening   `json:"openings"`
	CustomFields      map[string]any `json:"custom_fields,omitempty"`
	KeyedCustomFields map[string]any `json:"keyed_custom_fields,omitempty"`
	CreatedByUserID   *int64         `json:"created_by_user_id,omitempty"`
	UpdatedByUserID   *int64         `json:"updated_by_user_id,omitempty"`
}

// StageInterview describes an interview template attached to a job stage.
type StageInterview struct {
	ID                  int64  `json:"id"`
	Name                string `json:"name"`
	Schedulable         bool   `json:"schedulable"`
	EstimatedMinutes    int    `json:"estimated_minutes,omitempty"`
	DefaultInterviewer  string `json:"default_interviewer_users,omitempty"`
	InterviewKitContent string `json:"interview_kit_content,omitempty"`
}

// JobStage models a stage within a Greenhouse job's interview pipeline.
type JobStage struct {
	ID         int64            `json:"id"`
	Name       string           `json:"name"`
	CreatedAt  string           `json:"created_at"`
	UpdatedAt  string           `json:"updated_at"`
	JobID      int64            `json:"job_id"`
	Priority   int              `json:"priority"`
	Interviews []StageInterview `json:"interviews"`
}

// Candidate models a Greenhouse Harvest API v1 candidate profile.
type Candidate struct {
	ID                   int64          `json:"id"`
	FirstName            string         `json:"first_name"`
	LastName             string         `json:"last_name"`
	Company              string         `json:"company,omitempty"`
	Title                string         `json:"title,omitempty"`
	CreatedAt            string         `json:"created_at"`
	UpdatedAt            string         `json:"updated_at"`
	LastActivity         string         `json:"last_activity"`
	IsPrivate            bool           `json:"is_private"`
	PhotoURL             *string        `json:"photo_url"`
	Attachments          []Attachment   `json:"attachments"`
	ApplicationIDs       []int64        `json:"application_ids"`
	PhoneNumbers         []TypedValue   `json:"phone_numbers"`
	Addresses            []TypedValue   `json:"addresses"`
	EmailAddresses       []TypedValue   `json:"email_addresses"`
	WebsiteAddresses     []TypedValue   `json:"website_addresses"`
	SocialMediaAddresses []TypedValue   `json:"social_media_addresses"`
	Recruiter            *UserRef       `json:"recruiter"`
	Coordinator          *UserRef       `json:"coordinator"`
	CanEmail             bool           `json:"can_email"`
	Tags                 []string       `json:"tags"`
	Applications         []Application  `json:"applications"`
	CustomFields         map[string]any `json:"custom_fields,omitempty"`
	KeyedCustomFields    map[string]any `json:"keyed_custom_fields,omitempty"`
	CreatedByUserID      *int64         `json:"created_by_user_id,omitempty"`
	UpdatedByUserID      *int64         `json:"updated_by_user_id,omitempty"`
}

// ActivityNote models a note posted to a candidate's activity feed.
type ActivityNote struct {
	ID              int64  `json:"id"`
	CandidateID     int64  `json:"candidate_id"`
	CreatedAt       string `json:"created_at"`
	UserID          int64  `json:"user_id,omitempty"`
	Body            string `json:"body"`
	Visibility      string `json:"visibility"` // admin_only, private, public
	Private         bool   `json:"private"`
	CreatedByUserID *int64 `json:"created_by_user_id,omitempty"`
}

// Application models a candidate's application to a Greenhouse job.
type Application struct {
	ID                int64          `json:"id"`
	CandidateID       int64          `json:"candidate_id"`
	Prospect          bool           `json:"prospect"`
	AppliedAt         string         `json:"applied_at"`
	RejectedAt        *string        `json:"rejected_at"`
	LastActivityAt    string         `json:"last_activity_at"`
	Location          *LocationRef   `json:"location"`
	Source            *IDName        `json:"source"`
	CreditedTo        *UserRef       `json:"credited_to"`
	RejectionReason   *RejectionRef  `json:"rejection_reason"`
	RejectionDetails  map[string]any `json:"rejection_details,omitempty"`
	Jobs              []IDName       `json:"jobs"`
	JobPostID         *int64         `json:"job_post_id"`
	Status            string         `json:"status"` // active, rejected, hired
	CurrentStage      *IDName        `json:"current_stage"`
	Answers           []Answer       `json:"answers"`
	Attachments       []Attachment   `json:"attachments"`
	CustomFields      map[string]any `json:"custom_fields,omitempty"`
	KeyedCustomFields map[string]any `json:"keyed_custom_fields,omitempty"`
	StartDate         *string        `json:"start_date,omitempty"`
	OpeningID         *int64         `json:"opening_id,omitempty"`
	CloseReasonID     *int64         `json:"close_reason_id,omitempty"`
	CreatedByUserID   *int64         `json:"created_by_user_id,omitempty"`
	UpdatedByUserID   *int64         `json:"updated_by_user_id,omitempty"`
}

// Offer models a Greenhouse job offer associated with an application.
type Offer struct {
	ID                int64          `json:"id"`
	Version           int            `json:"version"`
	ApplicationID     int64          `json:"application_id"`
	JobID             int64          `json:"job_id,omitempty"`
	CandidateID       int64          `json:"candidate_id,omitempty"`
	Opening           *JobOpening    `json:"opening,omitempty"`
	CreatedAt         string         `json:"created_at"`
	UpdatedAt         string         `json:"updated_at"`
	SentAt            *string        `json:"sent_at"`
	ResolvedAt        *string        `json:"resolved_at"`
	StartsAt          *string        `json:"starts_at"`
	Status            string         `json:"status"` // unresolved, accepted, rejected, deprecated
	CustomFields      map[string]any `json:"custom_fields,omitempty"`
	KeyedCustomFields map[string]any `json:"keyed_custom_fields,omitempty"`
	CreatedByUserID   *int64         `json:"created_by_user_id,omitempty"`
	UpdatedByUserID   *int64         `json:"updated_by_user_id,omitempty"`
}

// InterviewTime represents Greenhouse's timestamp wrapper ({date_time}).
type InterviewTime struct {
	DateTime string `json:"date_time"`
}

// Interviewer represents an assigned interviewer on a scheduled interview.
type Interviewer struct {
	ID             int64  `json:"id"`
	EmployeeID     string `json:"employee_id,omitempty"`
	Name           string `json:"name,omitempty"`
	Email          string `json:"email,omitempty"`
	ResponseStatus string `json:"response_status,omitempty"`
	ScorecardID    *int64 `json:"scorecard_id"`
}

// ScheduledInterview models a scheduled interview for an application.
type ScheduledInterview struct {
	ID                   int64         `json:"id"`
	ApplicationID        int64         `json:"application_id"`
	ExternalEventID      string        `json:"external_event_id,omitempty"`
	Start                InterviewTime `json:"start"`
	End                  InterviewTime `json:"end"`
	Location             string        `json:"location,omitempty"`
	VideoConferencingURL string        `json:"video_conferencing_url,omitempty"`
	Status               string        `json:"status"` // scheduled, awaiting_feedback, complete
	CreatedAt            string        `json:"created_at"`
	UpdatedAt            string        `json:"updated_at"`
	Interview            *IDName       `json:"interview"`
	Organizer            *UserRef      `json:"organizer"`
	Interviewers         []Interviewer `json:"interviewers"`
	CreatedByUserID      *int64        `json:"created_by_user_id,omitempty"`
	UpdatedByUserID      *int64        `json:"updated_by_user_id,omitempty"`
}

// ScorecardAttribute represents an evaluated attribute on a scorecard.
type ScorecardAttribute struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Note   string `json:"note,omitempty"`
	Rating string `json:"rating"` // definitely_not, no, mixed, yes, strong_yes
}

// ScorecardQuestion represents a free-text question on a scorecard.
type ScorecardQuestion struct {
	ID       *int64 `json:"id,omitempty"`
	Question string `json:"question"`
	Answer   string `json:"answer"`
}

// Scorecard models an interviewer's submitted evaluation for an application.
type Scorecard struct {
	ID                    int64                `json:"id"`
	UpdatedAt             string               `json:"updated_at"`
	CreatedAt             string               `json:"created_at"`
	Interview             string               `json:"interview"`
	InterviewStep         *IDName              `json:"interview_step,omitempty"`
	CandidateID           int64                `json:"candidate_id"`
	ApplicationID         int64                `json:"application_id"`
	InterviewedAt         string               `json:"interviewed_at,omitempty"`
	SubmittedBy           *UserRef             `json:"submitted_by,omitempty"`
	Interviewer           *UserRef             `json:"interviewer,omitempty"`
	SubmittedAt           string               `json:"submitted_at,omitempty"`
	OverallRecommendation string               `json:"overall_recommendation"` // definitely_not, no, yes, strong_yes, no_decision
	Attributes            []ScorecardAttribute `json:"attributes"`
	Questions             []ScorecardQuestion  `json:"questions"`
}

// Webhook models a Greenhouse outbound webhook subscription.
type Webhook struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	Secret    string   `json:"secret,omitempty"`
	Events    []string `json:"events"`
	Active    bool     `json:"active"`
	CreatedAt string   `json:"created_at"`
}

// AuditRecord tracks On-Behalf-Of user actions performed via Harvest write endpoints.
type AuditRecord struct {
	ID         string `json:"id"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	OnBehalfOf int64  `json:"on_behalf_of"`
	Resource   string `json:"resource"`
	ResourceID string `json:"resource_id"`
	Timestamp  string `json:"timestamp"`
}

// FieldError models a validation error item in Greenhouse Harvest API 422 responses.
type FieldError struct {
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
}

// ErrorResponse models Greenhouse Harvest API error JSON payloads.
type ErrorResponse struct {
	Message string       `json:"message"`
	Errors  []FieldError `json:"errors,omitempty"`
}

// Generic parsing helpers used across handlers and Seed().

func stringFromAny(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return strings.TrimSpace(x.String())
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func int64FromAny(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func boolFromAny(v any, def bool) bool {
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		s := strings.TrimSpace(strings.ToLower(x))
		if s == "true" || s == "1" || s == "yes" {
			return true
		}
		if s == "false" || s == "0" || s == "no" {
			return false
		}
		return def
	default:
		return def
	}
}

func parseStringSlice(raw any) []string {
	if raw == nil {
		return []string{}
	}
	out := make([]string, 0)
	switch v := raw.(type) {
	case []string:
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, elem := range v {
			if s := stringFromAny(elem); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func decodeInto(raw any, dst any) error {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func idKey(id int64) string {
	return strconv.FormatInt(id, 10)
}

func strPtr(s string) *string {
	v := s
	return &v
}

func int64Ptr(v int64) *int64 {
	x := v
	return &x
}
