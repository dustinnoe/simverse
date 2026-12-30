package pagerduty

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin implements core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// Twin implements the PagerDuty REST API v2, Events API v2, and Webhooks v3 SaaS twin.
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

type authContext struct {
	cred saasutil.Credential
	kind string // "token" or "bearer"
}

func defaultUserEmail(tld string) string {
	return "oncall@acme." + tld
}

func defaultCredentials(tld string) []saasutil.Credential {
	email := defaultUserEmail(tld)
	return []saasutil.Credential{
		{
			ID:       "default-pd-api-key",
			Kind:     saasutil.AuthKindAPIKey,
			Token:    DefaultAPIKey,
			Owner:    "Simverse On-Call",
			Email:    email,
			Metadata: map[string]string{"user_id": DefaultUserID},
		},
		{
			ID:       "default-pd-oauth-token",
			Kind:     saasutil.AuthKindOAuthAccess,
			Token:    DefaultOAuthToken,
			Owner:    "Simverse On-Call",
			Email:    email,
			Scopes:   strings.Fields(DefaultOAuthScope),
			Metadata: map[string]string{"user_id": DefaultUserID},
		},
		{
			ID:           "default-pd-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        "Simverse PagerDuty App",
			Email:        email,
			Scopes:       strings.Fields(DefaultOAuthScope),
		},
	}
}

// New creates a new PagerDuty SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	tld = strings.TrimSpace(tld)
	if tld == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("pagerduty")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials(tld)),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse SaaS twin name.
func (t *Twin) Name() string { return "pagerduty" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"pagerduty." + t.tld,
		"api.pagerduty." + t.tld,
		"events.pagerduty." + t.tld,
	}
}

// Handler returns the HTTP handler serving PagerDuty REST API v2, Events API v2, and OAuth 2.0 endpoints.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted PagerDuty records and credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// AuthStore exposes the twin's persistent credential store for inspection and revocation.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// WebhookDeliveries returns all recorded outbound webhook delivery attempts.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

func (t *Twin) apiBaseURL() string {
	return "https://api.pagerduty." + t.tld
}

func (t *Twin) webBaseURL() string {
	return "https://pagerduty." + t.tld
}

func newPDID(prefix string) string {
	return prefix + strings.ToUpper(saasutil.RandomID("", 4))
}

func (t *Twin) userRef(u User) Reference {
	return Reference{
		ID:      u.ID,
		Type:    "user_reference",
		Summary: u.Name,
		Self:    t.apiBaseURL() + "/users/" + u.ID,
		HTMLURL: t.webBaseURL() + "/users/" + u.ID,
	}
}

func (t *Twin) serviceRef(s Service) Reference {
	return Reference{
		ID:      s.ID,
		Type:    "service_reference",
		Summary: s.Name,
		Self:    t.apiBaseURL() + "/services/" + s.ID,
		HTMLURL: t.webBaseURL() + "/service-directory/" + s.ID,
	}
}

func (t *Twin) escalationPolicyRef(ep EscalationPolicy) Reference {
	return Reference{
		ID:      ep.ID,
		Type:    "escalation_policy_reference",
		Summary: ep.Name,
		Self:    t.apiBaseURL() + "/escalation_policies/" + ep.ID,
		HTMLURL: t.webBaseURL() + "/escalation_policies/" + ep.ID,
	}
}

func (t *Twin) incidentRef(inc Incident) Reference {
	return Reference{
		ID:      inc.ID,
		Type:    "incident_reference",
		Summary: inc.Summary,
		Self:    t.apiBaseURL() + "/incidents/" + inc.ID,
		HTMLURL: t.webBaseURL() + "/incidents/" + inc.ID,
	}
}

// ensureBootstrappedLocked guarantees that default user, escalation policy, service, and priorities exist
// when operating on a freshly initialized or reset store.
func (t *Twin) ensureBootstrappedLocked(ctx context.Context) (twinMeta, error) {
	var meta twinMeta
	err := t.repo.Get(ctx, kindMeta, "state", &meta)
	if err == nil && meta.Bootstrapped {
		if meta.NextIncidentNumber <= 0 {
			meta.NextIncidentNumber = 1
		}
		return meta, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return meta, err
	}

	now := store.NowUTC()
	if err := t.ensureDefaultEntitiesLocked(ctx, now); err != nil {
		return meta, err
	}

	meta = twinMeta{
		Bootstrapped:       true,
		NextIncidentNumber: 1,
	}
	if err := t.repo.Put(ctx, kindMeta, "state", meta); err != nil {
		return meta, err
	}
	return meta, nil
}

func (t *Twin) ensureDefaultEntitiesLocked(ctx context.Context, now string) error {
	// Default User
	var existingUser User
	if err := t.repo.Get(ctx, kindUser, DefaultUserID, &existingUser); errors.Is(err, store.ErrNotFound) {
		u := User{
			ID:        DefaultUserID,
			Type:      "user",
			Summary:   "Simverse On-Call",
			Self:      t.apiBaseURL() + "/users/" + DefaultUserID,
			HTMLURL:   t.webBaseURL() + "/users/" + DefaultUserID,
			Name:      "Simverse On-Call",
			Email:     defaultUserEmail(t.tld),
			TimeZone:  "UTC",
			Color:     "teal",
			Role:      "admin",
			JobTitle:  "On-Call Engineer",
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			return err
		}
		existingUser = u
	} else if err != nil {
		return err
	}

	// Default Escalation Policy
	var existingEP EscalationPolicy
	if err := t.repo.Get(ctx, kindEscalationPolicy, DefaultEscalationPolicyID, &existingEP); errors.Is(err, store.ErrNotFound) {
		ep := EscalationPolicy{
			ID:          DefaultEscalationPolicyID,
			Type:        "escalation_policy",
			Summary:     "Default Escalation Policy",
			Self:        t.apiBaseURL() + "/escalation_policies/" + DefaultEscalationPolicyID,
			HTMLURL:     t.webBaseURL() + "/escalation_policies/" + DefaultEscalationPolicyID,
			Name:        "Default Escalation Policy",
			Description: "Default Simverse escalation policy",
			NumLoops:    0,
			EscalationRules: []EscalationRule{
				{
					ID:                       "PRULE01",
					EscalationDelayInMinutes: 30,
					Targets:                  []Reference{t.userRef(existingUser)},
				},
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := t.repo.Put(ctx, kindEscalationPolicy, ep.ID, ep); err != nil {
			return err
		}
		existingEP = ep
	} else if err != nil {
		return err
	}

	// Default Service with DefaultRoutingKey
	var existingSvc Service
	if err := t.repo.Get(ctx, kindService, DefaultServiceID, &existingSvc); errors.Is(err, store.ErrNotFound) {
		svc := Service{
			ID:               DefaultServiceID,
			Type:             "service",
			Summary:          "Default Service",
			Self:             t.apiBaseURL() + "/services/" + DefaultServiceID,
			HTMLURL:          t.webBaseURL() + "/service-directory/" + DefaultServiceID,
			Name:             "Default Service",
			Description:      "Default Simverse PagerDuty service",
			Status:           "active",
			AlertCreation:    "create_alerts_and_incidents",
			EscalationPolicy: t.escalationPolicyRef(existingEP),
			IntegrationKey:   DefaultRoutingKey,
			RoutingKey:       DefaultRoutingKey,
			Integrations: []Integration{
				{
					ID:             DefaultIntegrationID,
					Type:           "events_api_v2_inbound_integration",
					Summary:        "Events API v2",
					Self:           t.apiBaseURL() + "/services/" + DefaultServiceID + "/integrations/" + DefaultIntegrationID,
					HTMLURL:        t.webBaseURL() + "/services/" + DefaultServiceID + "/integrations/" + DefaultIntegrationID,
					Name:           "Events API v2",
					IntegrationKey: DefaultRoutingKey,
					CreatedAt:      now,
				},
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := t.repo.Put(ctx, kindService, svc.ID, svc); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	// Default Priorities P1-P5
	defaultPriorities := []Priority{
		{ID: "PPRI001", Name: "P1", Description: "Critical incident", Color: "a8171c", Order: 500000000},
		{ID: "PPRI002", Name: "P2", Description: "High severity incident", Color: "eb6016", Order: 400000000},
		{ID: "PPRI003", Name: "P3", Description: "Medium severity incident", Color: "f9b406", Order: 300000000},
		{ID: "PPRI004", Name: "P4", Description: "Low severity incident", Color: "555555", Order: 200000000},
		{ID: "PPRI005", Name: "P5", Description: "Informational incident", Color: "888888", Order: 100000000},
	}
	for _, p := range defaultPriorities {
		var cur Priority
		if err := t.repo.Get(ctx, kindPriority, p.ID, &cur); errors.Is(err, store.ErrNotFound) {
			p.Type = "priority"
			p.Summary = p.Name
			p.Self = t.apiBaseURL() + "/priorities/" + p.ID
			if err := t.repo.Put(ctx, kindPriority, p.ID, p); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	return nil
}

// Seed populates credentials, users, escalation policies, services, incidents, oncalls, and webhook subscriptions.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed pagerduty auth: %w", err)
	}

	now := store.NowUTC()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		return fmt.Errorf("bootstrap pagerduty defaults: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedService struct {
		Service
		EscalationPolicyID string `json:"escalation_policy_id"`
	}
	type seedNote struct {
		ID        string     `json:"id"`
		UserID    string     `json:"user_id"`
		User      *Reference `json:"user"`
		Content   string     `json:"content"`
		CreatedAt string     `json:"created_at"`
	}
	type seedIncident struct {
		Incident
		ServiceID          string     `json:"service_id"`
		EscalationPolicyID string     `json:"escalation_policy_id"`
		PriorityID         string     `json:"priority_id"`
		DedupKey           string     `json:"dedup_key"`
		Notes              []seedNote `json:"notes"`
	}
	type seedWebhook struct {
		ID             string                 `json:"id"`
		Description    string                 `json:"description"`
		Events         []string               `json:"events"`
		Filter         *WebhookFilter         `json:"filter"`
		DeliveryMethod *WebhookDeliveryMethod `json:"delivery_method"`
		URL            string                 `json:"url"`
		Secret         string                 `json:"secret"`
		Active         *bool                  `json:"active"`
	}

	var seed struct {
		Users                []User             `json:"users"`
		EscalationPolicies   []EscalationPolicy `json:"escalation_policies"`
		Services             []seedService      `json:"services"`
		Priorities           []Priority         `json:"priorities"`
		Incidents            []seedIncident     `json:"incidents"`
		OnCalls              []OnCall           `json:"oncalls"`
		WebhookSubscriptions []seedWebhook      `json:"webhook_subscriptions"`
		Webhooks             []seedWebhook      `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode pagerduty seed: %w", err)
	}

	// Priorities
	for _, p := range seed.Priorities {
		if p.ID == "" {
			p.ID = newPDID("PPRI")
		}
		p.Type = "priority"
		if p.Summary == "" {
			p.Summary = p.Name
		}
		p.Self = t.apiBaseURL() + "/priorities/" + p.ID
		if err := t.repo.Put(ctx, kindPriority, p.ID, p); err != nil {
			return err
		}
	}

	// Users
	for _, u := range seed.Users {
		if u.ID == "" {
			u.ID = newPDID("PUSR")
		}
		u.Type = "user"
		if u.Name == "" {
			u.Name = u.Email
		}
		if u.Summary == "" {
			u.Summary = u.Name
		}
		if u.TimeZone == "" {
			u.TimeZone = "UTC"
		}
		if u.Role == "" {
			u.Role = "user"
		}
		u.Self = t.apiBaseURL() + "/users/" + u.ID
		u.HTMLURL = t.webBaseURL() + "/users/" + u.ID
		if u.CreatedAt == "" {
			u.CreatedAt = now
		}
		if u.UpdatedAt == "" {
			u.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
			return err
		}
	}

	// Escalation Policies
	for _, ep := range seed.EscalationPolicies {
		if ep.ID == "" {
			ep.ID = newPDID("PESP")
		}
		ep.Type = "escalation_policy"
		if ep.Summary == "" {
			ep.Summary = ep.Name
		}
		ep.Self = t.apiBaseURL() + "/escalation_policies/" + ep.ID
		ep.HTMLURL = t.webBaseURL() + "/escalation_policies/" + ep.ID
		for i := range ep.EscalationRules {
			if ep.EscalationRules[i].ID == "" {
				ep.EscalationRules[i].ID = newPDID("PRUL")
			}
			if ep.EscalationRules[i].EscalationDelayInMinutes <= 0 {
				ep.EscalationRules[i].EscalationDelayInMinutes = 30
			}
			for j := range ep.EscalationRules[i].Targets {
				ep.EscalationRules[i].Targets[j] = t.enrichUserRefLocked(ctx, ep.EscalationRules[i].Targets[j])
			}
		}
		if ep.CreatedAt == "" {
			ep.CreatedAt = now
		}
		if ep.UpdatedAt == "" {
			ep.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindEscalationPolicy, ep.ID, ep); err != nil {
			return err
		}
	}

	// Services
	for _, ss := range seed.Services {
		svc := ss.Service
		if svc.ID == "" {
			svc.ID = newPDID("PSVC")
		}
		svc.Type = "service"
		if svc.Summary == "" {
			svc.Summary = svc.Name
		}
		if svc.Status == "" {
			svc.Status = "active"
		}
		if svc.AlertCreation == "" {
			svc.AlertCreation = "create_alerts_and_incidents"
		}
		epID := ss.EscalationPolicyID
		if epID == "" {
			epID = svc.EscalationPolicy.ID
		}
		if epID == "" {
			epID = DefaultEscalationPolicyID
		}
		var ep EscalationPolicy
		if err := t.repo.Get(ctx, kindEscalationPolicy, epID, &ep); err == nil {
			svc.EscalationPolicy = t.escalationPolicyRef(ep)
		} else {
			svc.EscalationPolicy = Reference{ID: epID, Type: "escalation_policy_reference"}
		}

		if svc.IntegrationKey == "" && svc.RoutingKey != "" {
			svc.IntegrationKey = svc.RoutingKey
		} else if svc.RoutingKey == "" && svc.IntegrationKey != "" {
			svc.RoutingKey = svc.IntegrationKey
		} else if svc.IntegrationKey == "" && svc.RoutingKey == "" {
			rk := saasutil.RandomID("", 16)
			svc.IntegrationKey = rk
			svc.RoutingKey = rk
		}
		if len(svc.Integrations) == 0 {
			intID := newPDID("PINT")
			svc.Integrations = []Integration{
				{
					ID:             intID,
					Type:           "events_api_v2_inbound_integration",
					Summary:        "Events API v2",
					Self:           t.apiBaseURL() + "/services/" + svc.ID + "/integrations/" + intID,
					HTMLURL:        t.webBaseURL() + "/services/" + svc.ID + "/integrations/" + intID,
					Name:           "Events API v2",
					IntegrationKey: svc.IntegrationKey,
					CreatedAt:      now,
				},
			}
		}
		svc.Self = t.apiBaseURL() + "/services/" + svc.ID
		svc.HTMLURL = t.webBaseURL() + "/service-directory/" + svc.ID
		if svc.CreatedAt == "" {
			svc.CreatedAt = now
		}
		if svc.UpdatedAt == "" {
			svc.UpdatedAt = now
		}
		if err := t.repo.Put(ctx, kindService, svc.ID, svc); err != nil {
			return err
		}
	}

	// Incidents
	for _, si := range seed.Incidents {
		inc := si.Incident
		if inc.ID == "" {
			inc.ID = newPDID("PINC")
		}
		if inc.IncidentNumber <= 0 {
			inc.IncidentNumber = meta.NextIncidentNumber
			meta.NextIncidentNumber++
		} else if inc.IncidentNumber >= meta.NextIncidentNumber {
			meta.NextIncidentNumber = inc.IncidentNumber + 1
		}
		inc.Type = "incident"
		if inc.Description == "" {
			inc.Description = inc.Title
		}
		if inc.Title == "" {
			inc.Title = inc.Description
		}
		if inc.Summary == "" {
			inc.Summary = fmt.Sprintf("[#%d] %s", inc.IncidentNumber, inc.Title)
		}
		if inc.Status == "" {
			inc.Status = "triggered"
		}
		if inc.Urgency == "" {
			inc.Urgency = "high"
		}
		if inc.IncidentKey == "" && si.DedupKey != "" {
			inc.IncidentKey = si.DedupKey
		}
		if inc.IncidentKey == "" {
			inc.IncidentKey = saasutil.RandomID("", 16)
		}
		svcID := si.ServiceID
		if svcID == "" {
			svcID = inc.Service.ID
		}
		if svcID == "" {
			svcID = DefaultServiceID
		}
		var svc Service
		if err := t.repo.Get(ctx, kindService, svcID, &svc); err == nil {
			inc.Service = t.serviceRef(svc)
			if si.EscalationPolicyID == "" && inc.EscalationPolicy.ID == "" {
				inc.EscalationPolicy = svc.EscalationPolicy
			}
		} else {
			inc.Service = Reference{ID: svcID, Type: "service_reference"}
		}

		epID := si.EscalationPolicyID
		if epID == "" {
			epID = inc.EscalationPolicy.ID
		}
		if epID == "" {
			epID = DefaultEscalationPolicyID
		}
		var ep EscalationPolicy
		if err := t.repo.Get(ctx, kindEscalationPolicy, epID, &ep); err == nil {
			inc.EscalationPolicy = t.escalationPolicyRef(ep)
		}
		if inc.EscalationLevel <= 0 {
			inc.EscalationLevel = 1
		}
		if len(inc.Assignments) == 0 && len(ep.EscalationRules) > 0 {
			inc.Assignments = t.assignmentsForLevel(ep, inc.EscalationLevel, now)
		}
		if inc.Assignments == nil {
			inc.Assignments = []Assignment{}
		}
		if inc.Acknowledgements == nil {
			inc.Acknowledgements = []Acknowledgement{}
		}
		if si.PriorityID != "" {
			var p Priority
			if err := t.repo.Get(ctx, kindPriority, si.PriorityID, &p); err == nil {
				inc.Priority = &p
			}
		}
		inc.Self = t.apiBaseURL() + "/incidents/" + inc.ID
		inc.HTMLURL = t.webBaseURL() + "/incidents/" + inc.ID
		if inc.CreatedAt == "" {
			inc.CreatedAt = now
		}
		if inc.UpdatedAt == "" {
			inc.UpdatedAt = now
		}
		if inc.LastStatusChangeAt == "" {
			inc.LastStatusChangeAt = inc.UpdatedAt
		}
		if err := t.repo.Put(ctx, kindIncident, inc.ID, inc); err != nil {
			return err
		}

		// Initial trigger log entry
		_ = t.appendLogEntryLocked(ctx, inc, "trigger_log_entry", fmt.Sprintf("Triggered incident %s", inc.Summary), nil, &LogEntryChannel{Type: "api", Summary: inc.Title}, nil)

		// Optional seeded notes
		for _, sn := range si.Notes {
			noteID := sn.ID
			if noteID == "" {
				noteID = newPDID("PNOT")
			}
			var uRef Reference
			if sn.User != nil && sn.User.ID != "" {
				uRef = t.enrichUserRefLocked(ctx, *sn.User)
			} else if sn.UserID != "" {
				uRef = t.enrichUserRefLocked(ctx, Reference{ID: sn.UserID, Type: "user_reference"})
			} else {
				uRef = t.enrichUserRefLocked(ctx, Reference{ID: DefaultUserID, Type: "user_reference"})
			}
			ts := sn.CreatedAt
			if ts == "" {
				ts = now
			}
			note := IncidentNote{
				ID:         noteID,
				IncidentID: inc.ID,
				User:       uRef,
				Content:    sn.Content,
				CreatedAt:  ts,
			}
			if err := t.repo.Put(ctx, kindNote, noteKey(inc.ID, note.ID), note); err != nil {
				return err
			}
		}
	}

	// Explicit On-Calls (optional)
	for _, oc := range seed.OnCalls {
		if oc.ID == "" {
			oc.ID = newPDID("PONC")
		}
		if oc.EscalationLevel <= 0 {
			oc.EscalationLevel = 1
		}
		oc.User = t.enrichUserRefLocked(ctx, oc.User)
		if oc.EscalationPolicy.ID != "" {
			var ep EscalationPolicy
			if err := t.repo.Get(ctx, kindEscalationPolicy, oc.EscalationPolicy.ID, &ep); err == nil {
				oc.EscalationPolicy = t.escalationPolicyRef(ep)
			}
		}
		if err := t.repo.Put(ctx, kindOnCall, oc.ID, oc); err != nil {
			return err
		}
	}

	// Webhook Subscriptions
	allHooks := append(seed.WebhookSubscriptions, seed.Webhooks...)
	for _, sh := range allHooks {
		sub := WebhookSubscription{
			ID:          sh.ID,
			Type:        "webhook_subscription",
			Description: sh.Description,
			Events:      sh.Events,
			Active:      true,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if sub.ID == "" {
			sub.ID = newPDID("PWEB")
		}
		if sh.Active != nil {
			sub.Active = *sh.Active
		}
		if sh.Filter != nil && sh.Filter.Type != "" {
			sub.Filter = *sh.Filter
		} else {
			sub.Filter = WebhookFilter{Type: "account_reference"}
		}
		if sh.DeliveryMethod != nil {
			sub.DeliveryMethod = *sh.DeliveryMethod
		}
		if sub.DeliveryMethod.Type == "" {
			sub.DeliveryMethod.Type = "http_delivery_method"
		}
		if sub.DeliveryMethod.URL == "" {
			sub.DeliveryMethod.URL = sh.URL
		}
		if sub.DeliveryMethod.Secret == "" {
			sub.DeliveryMethod.Secret = sh.Secret
		}
		if sub.DeliveryMethod.Secret == "" {
			sub.DeliveryMethod.Secret = saasutil.RandomID("pd_whsec_", 16)
		}
		if sub.DeliveryMethod.ID == "" {
			sub.DeliveryMethod.ID = newPDID("PDLM")
		}
		if len(sub.Events) == 0 {
			sub.Events = []string{"incident.triggered", "incident.acknowledged", "incident.resolved"}
		}
		sub.Summary = sub.Description
		sub.Self = t.apiBaseURL() + "/webhook_subscriptions/" + sub.ID
		if err := t.repo.Put(ctx, kindWebhookSubscription, sub.ID, sub); err != nil {
			return err
		}
	}

	return t.repo.Put(ctx, kindMeta, "state", meta)
}

// ---------- Error helpers ----------

func writeUnauthorized(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusUnauthorized, apiErrorEnvelope{
		Error: apiErrorBody{
			Message: "You are not authorized to perform this action",
			Code:    2006,
		},
	})
}

func writeNotFound(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusNotFound, apiErrorEnvelope{
		Error: apiErrorBody{
			Message: "Not Found",
			Code:    2100,
		},
	})
}

func writeBadRequest(w http.ResponseWriter, errs ...string) {
	saasutil.WriteJSON(w, http.StatusBadRequest, apiErrorEnvelope{
		Error: apiErrorBody{
			Message: "Invalid Input Provided",
			Code:    2001,
			Errors:  errs,
		},
	})
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	saasutil.WriteJSON(w, http.StatusMethodNotAllowed, apiErrorEnvelope{
		Error: apiErrorBody{
			Message: "Method Not Allowed",
			Code:    2005,
		},
	})
}

// ---------- Auth ----------

func (t *Twin) authenticateREST(r *http.Request) (*authContext, bool) {
	ctx := r.Context()
	if tok, ok := saasutil.ExtractPagerDutyToken(r); ok {
		if cred, valid := t.auth.ValidateToken(ctx, tok, saasutil.AuthKindAPIKey, saasutil.AuthKindToken); valid {
			return &authContext{cred: cred, kind: "token"}, true
		}
		return nil, false
	}
	if tok, ok := saasutil.ExtractBearer(r); ok {
		if cred, valid := t.auth.ValidateToken(ctx, tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess); valid {
			return &authContext{cred: cred, kind: "bearer"}, true
		}
		return nil, false
	}
	return nil, false
}

func (t *Twin) resolveAuthUserLocked(ctx context.Context, ac *authContext) User {
	if ac != nil {
		if uid := ac.cred.Metadata["user_id"]; uid != "" {
			var u User
			if err := t.repo.Get(ctx, kindUser, uid, &u); err == nil {
				return u
			}
		}
		if ac.cred.Email != "" {
			if u, ok := t.findUserByEmailLocked(ctx, ac.cred.Email); ok {
				return u
			}
		}
	}
	var def User
	if err := t.repo.Get(ctx, kindUser, DefaultUserID, &def); err == nil {
		if ac == nil || ac.cred.Email == "" || strings.EqualFold(ac.cred.Email, def.Email) {
			return def
		}
	}
	// Synthesize user representation from credential
	name := "Simverse User"
	email := defaultUserEmail(t.tld)
	id := DefaultUserID
	if ac != nil {
		if ac.cred.Owner != "" {
			name = ac.cred.Owner
		}
		if ac.cred.Email != "" {
			email = ac.cred.Email
		}
		if ac.cred.ID != "" {
			id = ac.cred.ID
		}
	}
	return User{
		ID:       id,
		Type:     "user",
		Summary:  name,
		Self:     t.apiBaseURL() + "/users/" + id,
		HTMLURL:  t.webBaseURL() + "/users/" + id,
		Name:     name,
		Email:    email,
		TimeZone: "UTC",
		Role:     "user",
	}
}

func (t *Twin) resolveActorLocked(ctx context.Context, r *http.Request, ac *authContext) Reference {
	fromEmail := strings.TrimSpace(r.Header.Get("From"))
	if fromEmail != "" {
		if u, ok := t.findUserByEmailLocked(ctx, fromEmail); ok {
			return t.userRef(u)
		}
		return Reference{
			Type:    "user_reference",
			Summary: fromEmail,
		}
	}
	u := t.resolveAuthUserLocked(ctx, ac)
	return t.userRef(u)
}

// ---------- Main HTTP Router ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimRight(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	// Unauthenticated health endpoints
	if (path == "/" || path == "/health") && r.Method == http.MethodGet {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"service": "pagerduty",
		})
		return
	}

	// OAuth 2.0 token endpoint
	if path == "/oauth/token" {
		t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
			TokenPrefix:   "pd_oauth_",
			RefreshPrefix: "pd_refresh_",
			DefaultScope:  DefaultOAuthScope,
			ExpiresIn:     86400,
		})
		return
	}

	// Events API v2 endpoint (authenticated by routing_key in JSON body; no Authorization header required)
	if path == "/v2/enqueue" {
		if r.Method != http.MethodPost {
			writeMethodNotAllowed(w)
			return
		}
		t.handleEventsV2Enqueue(w, r)
		return
	}

	// All REST API v2 & Webhooks v3 endpoints require valid REST authentication
	ac, ok := t.authenticateREST(r)
	if !ok {
		writeUnauthorized(w)
		return
	}

	// Route REST paths
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(segs) == 0 {
		writeNotFound(w)
		return
	}

	switch segs[0] {
	case "incidents":
		t.routeIncidents(w, r, ac, segs)
	case "services":
		t.routeServices(w, r, ac, segs)
	case "users":
		t.routeUsers(w, r, ac, segs)
	case "escalation_policies":
		t.routeEscalationPolicies(w, r, ac, segs)
	case "oncalls":
		if len(segs) == 1 && r.Method == http.MethodGet {
			t.handleListOnCalls(w, r)
			return
		}
		writeMethodNotAllowed(w)
	case "priorities":
		if len(segs) == 1 && r.Method == http.MethodGet {
			t.handleListPriorities(w, r)
			return
		}
		writeMethodNotAllowed(w)
	case "webhook_subscriptions":
		t.routeWebhookSubscriptions(w, r, ac, segs)
	default:
		writeNotFound(w)
	}
}

// ---------- Events API v2 ----------

func (t *Twin) handleEventsV2Enqueue(w http.ResponseWriter, r *http.Request) {
	var req EventsV2Request
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"status":  "invalid event",
			"message": "Event object is invalid",
			"errors":  []string{"Invalid JSON payload"},
		})
		return
	}

	req.RoutingKey = strings.TrimSpace(req.RoutingKey)
	req.EventAction = strings.ToLower(strings.TrimSpace(req.EventAction))
	req.DedupKey = strings.TrimSpace(req.DedupKey)

	if req.RoutingKey == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"status":  "invalid event",
			"message": "Event object is invalid",
			"errors":  []string{"'routing_key' is required"},
		})
		return
	}

	if req.EventAction != "trigger" && req.EventAction != "acknowledge" && req.EventAction != "resolve" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"status":  "invalid event",
			"message": "Event object is invalid",
			"errors":  []string{"'event_action' must be one of 'trigger', 'acknowledge', 'resolve'"},
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "message": err.Error()})
		return
	}

	svc, found := t.findServiceByRoutingKeyLocked(ctx, req.RoutingKey)
	if !found {
		saasutil.WriteJSON(w, http.StatusForbidden, map[string]any{
			"status":  "invalid event",
			"message": "Invalid routing key",
			"errors":  []string{"Routing key does not match any active service integration"},
		})
		return
	}

	now := store.NowUTC()

	switch req.EventAction {
	case "trigger":
		if req.Payload == nil || strings.TrimSpace(req.Payload.Summary) == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"status":  "invalid event",
				"message": "Event object is invalid",
				"errors":  []string{"'payload.summary' is required for trigger events"},
			})
			return
		}
		sev := strings.ToLower(strings.TrimSpace(req.Payload.Severity))
		if sev == "" {
			sev = "error"
		}
		switch sev {
		case "critical", "error", "warning", "info":
		default:
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"status":  "invalid event",
				"message": "Event object is invalid",
				"errors":  []string{"'payload.severity' must be one of 'critical', 'error', 'warning', 'info'"},
			})
			return
		}

		dedupKey := req.DedupKey
		if dedupKey == "" {
			dedupKey = saasutil.RandomID("", 16)
		}

		// Deduplicate against an existing open (triggered/acknowledged) incident on the same service with the same dedup_key.
		if existing, ok := t.findOpenIncidentByDedupKeyLocked(ctx, svc.ID, dedupKey); ok {
			existing.UpdatedAt = now
			_ = t.repo.Put(ctx, kindIncident, existing.ID, existing)
			details := map[string]any{
				"dedup_key": dedupKey,
				"severity":  sev,
				"source":    req.Payload.Source,
			}
			if len(req.Payload.CustomDetails) > 0 {
				details["custom_details"] = req.Payload.CustomDetails
			}
			_ = t.appendLogEntryLocked(ctx, existing, "trigger_log_entry", fmt.Sprintf("Deduplicated event: %s", req.Payload.Summary), nil, &LogEntryChannel{
				Type:    "events_api_v2",
				Summary: req.Payload.Summary,
				Details: details,
			}, nil)
			saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
				"status":    "success",
				"message":   "Event processed",
				"dedup_key": dedupKey,
			})
			return
		}

		// Create new incident
		urgency := "high"
		if sev == "info" || sev == "warning" {
			urgency = "low"
		}
		var ep EscalationPolicy
		_ = t.repo.Get(ctx, kindEscalationPolicy, svc.EscalationPolicy.ID, &ep)
		assignments := t.assignmentsForLevel(ep, 1, now)

		incID := newPDID("PINC")
		incNum := meta.NextIncidentNumber
		meta.NextIncidentNumber++
		_ = t.repo.Put(ctx, kindMeta, "state", meta)

		summaryText := strings.TrimSpace(req.Payload.Summary)
		bodyDetails := summaryText
		if req.Payload.Source != "" {
			bodyDetails = fmt.Sprintf("%s (source: %s, severity: %s)", summaryText, req.Payload.Source, sev)
		}

		inc := Incident{
			ID:                 incID,
			Type:               "incident",
			Summary:            fmt.Sprintf("[#%d] %s", incNum, summaryText),
			Self:               t.apiBaseURL() + "/incidents/" + incID,
			HTMLURL:            t.webBaseURL() + "/incidents/" + incID,
			IncidentNumber:     incNum,
			Title:              summaryText,
			Description:        summaryText,
			Status:             "triggered",
			IncidentKey:        dedupKey,
			Urgency:            urgency,
			Service:            t.serviceRef(svc),
			EscalationPolicy:   svc.EscalationPolicy,
			EscalationLevel:    1,
			Assignments:        assignments,
			Acknowledgements:   []Acknowledgement{},
			Body:               &IncidentBody{Type: "incident_body", Details: bodyDetails},
			LastStatusChangeAt: now,
			CreatedAt:          now,
			UpdatedAt:          now,
		}
		if err := t.repo.Put(ctx, kindIncident, inc.ID, inc); err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"status": "error", "message": err.Error()})
			return
		}

		details := map[string]any{
			"dedup_key": dedupKey,
			"severity":  sev,
			"source":    req.Payload.Source,
		}
		if req.Payload.Component != "" {
			details["component"] = req.Payload.Component
		}
		if req.Payload.Group != "" {
			details["group"] = req.Payload.Group
		}
		if req.Payload.Class != "" {
			details["class"] = req.Payload.Class
		}
		if len(req.Payload.CustomDetails) > 0 {
			details["custom_details"] = req.Payload.CustomDetails
		}

		_ = t.appendLogEntryLocked(ctx, inc, "trigger_log_entry", fmt.Sprintf("Triggered through Events API v2: %s", summaryText), nil, &LogEntryChannel{
			Type:    "events_api_v2",
			Summary: summaryText,
			Details: details,
		}, nil)

		t.dispatchWebhookLocked(ctx, "incident.triggered", inc, nil)

		saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
			"status":    "success",
			"message":   "Event processed",
			"dedup_key": dedupKey,
		})

	case "acknowledge":
		if req.DedupKey == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"status":  "invalid event",
				"message": "Event object is invalid",
				"errors":  []string{"'dedup_key' is required for acknowledge events"},
			})
			return
		}
		if inc, ok := t.findOpenIncidentByDedupKeyLocked(ctx, svc.ID, req.DedupKey); ok {
			if inc.Status != "acknowledged" {
				inc.Status = "acknowledged"
				inc.LastStatusChangeAt = now
				inc.UpdatedAt = now
				agent := Reference{Type: "service_reference", ID: svc.ID, Summary: svc.Name}
				inc.Acknowledgements = append(inc.Acknowledgements, Acknowledgement{At: now, Acknowledger: agent})
				_ = t.repo.Put(ctx, kindIncident, inc.ID, inc)
				_ = t.appendLogEntryLocked(ctx, inc, "acknowledge_log_entry", "Acknowledged through Events API v2", &agent, &LogEntryChannel{Type: "events_api_v2"}, nil)
				t.dispatchWebhookLocked(ctx, "incident.acknowledged", inc, &agent)
			}
		}
		saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
			"status":    "success",
			"message":   "Event processed",
			"dedup_key": req.DedupKey,
		})

	case "resolve":
		if req.DedupKey == "" {
			saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
				"status":  "invalid event",
				"message": "Event object is invalid",
				"errors":  []string{"'dedup_key' is required for resolve events"},
			})
			return
		}
		if inc, ok := t.findOpenIncidentByDedupKeyLocked(ctx, svc.ID, req.DedupKey); ok {
			inc.Status = "resolved"
			inc.Acknowledgements = []Acknowledgement{}
			inc.ResolvedAt = now
			inc.LastStatusChangeAt = now
			inc.UpdatedAt = now
			agent := Reference{Type: "service_reference", ID: svc.ID, Summary: svc.Name}
			_ = t.repo.Put(ctx, kindIncident, inc.ID, inc)
			_ = t.appendLogEntryLocked(ctx, inc, "resolve_log_entry", "Resolved through Events API v2", &agent, &LogEntryChannel{Type: "events_api_v2"}, nil)
			t.dispatchWebhookLocked(ctx, "incident.resolved", inc, &agent)
		}
		saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
			"status":    "success",
			"message":   "Event processed",
			"dedup_key": req.DedupKey,
		})
	}
}

// ---------- Incidents REST API v2 ----------

func (t *Twin) routeIncidents(w http.ResponseWriter, r *http.Request, ac *authContext, segs []string) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListIncidents(w, r)
		case http.MethodPost:
			t.handleCreateIncident(w, r, ac)
		case http.MethodPut:
			t.handleBulkUpdateIncidents(w, r, ac)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		id := segs[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetIncident(w, r, id)
		case http.MethodPut:
			t.handleUpdateIncident(w, r, ac, id)
		default:
			writeMethodNotAllowed(w)
		}
	case 3:
		id := segs[1]
		sub := segs[2]
		switch sub {
		case "notes":
			switch r.Method {
			case http.MethodGet:
				t.handleListIncidentNotes(w, r, id)
			case http.MethodPost:
				t.handleCreateIncidentNote(w, r, ac, id)
			default:
				writeMethodNotAllowed(w)
			}
		case "log_entries":
			if r.Method == http.MethodGet {
				t.handleListIncidentLogEntries(w, r, id)
			} else {
				writeMethodNotAllowed(w)
			}
		default:
			writeNotFound(w)
		}
	default:
		writeNotFound(w)
	}
}

func (t *Twin) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	all, err := t.listIncidentsLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	statuses := toLowerSet(queryArray(r, "statuses"))
	serviceIDs := toExactSet(queryArray(r, "service_ids"))
	urgencies := toLowerSet(queryArray(r, "urgencies"))
	userIDs := toExactSet(queryArray(r, "user_ids"))
	incKey := strings.TrimSpace(r.URL.Query().Get("incident_key"))
	since := parseOptionalTime(r.URL.Query().Get("since"))
	until := parseOptionalTime(r.URL.Query().Get("until"))

	filtered := make([]Incident, 0, len(all))
	for _, inc := range all {
		if len(statuses) > 0 && !statuses[strings.ToLower(inc.Status)] {
			continue
		}
		if len(serviceIDs) > 0 && !serviceIDs[inc.Service.ID] {
			continue
		}
		if len(urgencies) > 0 && !urgencies[strings.ToLower(inc.Urgency)] {
			continue
		}
		if len(userIDs) > 0 {
			matchedUser := false
			for _, a := range inc.Assignments {
				if userIDs[a.Assignee.ID] {
					matchedUser = true
					break
				}
			}
			if !matchedUser {
				continue
			}
		}
		if incKey != "" && inc.IncidentKey != incKey {
			continue
		}
		if !since.IsZero() || !until.IsZero() {
			ct, err := time.Parse(time.RFC3339, inc.CreatedAt)
			if err == nil {
				if !since.IsZero() && ct.Before(since) {
					continue
				}
				if !until.IsZero() && ct.After(until) {
					continue
				}
			}
		}
		filtered = append(filtered, inc)
	}

	sortBy := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sort_by")))
	sort.Slice(filtered, func(i, j int) bool {
		switch sortBy {
		case "created_at:desc":
			return filtered[i].CreatedAt > filtered[j].CreatedAt
		case "incident_number:desc":
			return filtered[i].IncidentNumber > filtered[j].IncidentNumber
		case "incident_number:asc":
			return filtered[i].IncidentNumber < filtered[j].IncidentNumber
		case "urgency:desc":
			return filtered[i].Urgency < filtered[j].Urgency // "high" < "low"
		default:
			return filtered[i].IncidentNumber < filtered[j].IncidentNumber
		}
	})

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"incidents": page,
		"limit":     limit,
		"offset":    offset,
		"more":      more,
		"total":     len(filtered),
	})
}

func (t *Twin) handleCreateIncident(w http.ResponseWriter, r *http.Request, ac *authContext) {
	var body struct {
		Incident *struct {
			Type             string        `json:"type"`
			Title            string        `json:"title"`
			Service          *Reference    `json:"service"`
			Urgency          string        `json:"urgency"`
			IncidentKey      string        `json:"incident_key"`
			Body             *IncidentBody `json:"body"`
			EscalationPolicy *Reference    `json:"escalation_policy"`
			Priority         *Reference    `json:"priority"`
			Assignments      []Assignment  `json:"assignments"`
		} `json:"incident"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.Incident == nil {
		writeBadRequest(w, "Request body must contain an 'incident' object")
		return
	}
	req := body.Incident
	req.Title = strings.TrimSpace(req.Title)
	if req.Title == "" {
		writeBadRequest(w, "Title is required")
		return
	}
	if req.Service == nil || strings.TrimSpace(req.Service.ID) == "" {
		writeBadRequest(w, "Service reference with id is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	var svc Service
	if err := t.repo.Get(ctx, kindService, strings.TrimSpace(req.Service.ID), &svc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeBadRequest(w, fmt.Sprintf("Service %q not found", req.Service.ID))
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	urgency := strings.ToLower(strings.TrimSpace(req.Urgency))
	if urgency == "" {
		urgency = "high"
	}
	if urgency != "high" && urgency != "low" {
		writeBadRequest(w, "Urgency must be 'high' or 'low'")
		return
	}

	epRef := svc.EscalationPolicy
	if req.EscalationPolicy != nil && strings.TrimSpace(req.EscalationPolicy.ID) != "" {
		var ep EscalationPolicy
		if err := t.repo.Get(ctx, kindEscalationPolicy, strings.TrimSpace(req.EscalationPolicy.ID), &ep); err != nil {
			writeBadRequest(w, fmt.Sprintf("Escalation policy %q not found", req.EscalationPolicy.ID))
			return
		}
		epRef = t.escalationPolicyRef(ep)
	}

	now := store.NowUTC()
	var assignments []Assignment
	if len(req.Assignments) > 0 {
		assignments = make([]Assignment, 0, len(req.Assignments))
		for _, a := range req.Assignments {
			at := a.At
			if at == "" {
				at = now
			}
			assignments = append(assignments, Assignment{
				At:       at,
				Assignee: t.enrichUserRefLocked(ctx, a.Assignee),
			})
		}
	} else {
		var ep EscalationPolicy
		if err := t.repo.Get(ctx, kindEscalationPolicy, epRef.ID, &ep); err == nil {
			assignments = t.assignmentsForLevel(ep, 1, now)
		} else {
			assignments = []Assignment{}
		}
	}

	var priority *Priority
	if req.Priority != nil && strings.TrimSpace(req.Priority.ID) != "" {
		var p Priority
		if err := t.repo.Get(ctx, kindPriority, strings.TrimSpace(req.Priority.ID), &p); err == nil {
			priority = &p
		} else {
			priority = &Priority{
				ID:      strings.TrimSpace(req.Priority.ID),
				Type:    "priority",
				Summary: req.Priority.Summary,
				Name:    req.Priority.Summary,
			}
		}
	}

	incKey := strings.TrimSpace(req.IncidentKey)
	if incKey == "" {
		incKey = saasutil.RandomID("", 16)
	}

	incID := newPDID("PINC")
	incNum := meta.NextIncidentNumber
	meta.NextIncidentNumber++
	_ = t.repo.Put(ctx, kindMeta, "state", meta)

	actor := t.resolveActorLocked(ctx, r, ac)

	inc := Incident{
		ID:                 incID,
		Type:               "incident",
		Summary:            fmt.Sprintf("[#%d] %s", incNum, req.Title),
		Self:               t.apiBaseURL() + "/incidents/" + incID,
		HTMLURL:            t.webBaseURL() + "/incidents/" + incID,
		IncidentNumber:     incNum,
		Title:              req.Title,
		Description:        req.Title,
		Status:             "triggered",
		IncidentKey:        incKey,
		Urgency:            urgency,
		Service:            t.serviceRef(svc),
		EscalationPolicy:   epRef,
		EscalationLevel:    1,
		Assignments:        assignments,
		Acknowledgements:   []Acknowledgement{},
		Priority:           priority,
		Body:               req.Body,
		LastStatusChangeAt: now,
		LastStatusChangeBy: &actor,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := t.repo.Put(ctx, kindIncident, inc.ID, inc); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	_ = t.appendLogEntryLocked(ctx, inc, "trigger_log_entry", fmt.Sprintf("Triggered through the API by %s", actor.Summary), &actor, &LogEntryChannel{Type: "api", Summary: req.Title}, nil)
	t.dispatchWebhookLocked(ctx, "incident.triggered", inc, &actor)

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"incident": inc,
	})
}

func (t *Twin) handleGetIncident(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var inc Incident
	if err := t.repo.Get(ctx, kindIncident, id, &inc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"incident": inc})
}

type incidentUpdatePayload struct {
	ID               string           `json:"id,omitempty"`
	Status           *string          `json:"status"`
	Title            *string          `json:"title"`
	Urgency          *string          `json:"urgency"`
	Resolution       *string          `json:"resolution"`
	EscalationLevel  *int             `json:"escalation_level"`
	EscalationPolicy *Reference       `json:"escalation_policy"`
	Assignments      *[]Assignment    `json:"assignments"`
	Priority         json.RawMessage  `json:"priority"`
}

func (t *Twin) applyIncidentUpdateLocked(ctx context.Context, r *http.Request, ac *authContext, id string, patch incidentUpdatePayload) (Incident, int, string) {
	var inc Incident
	if err := t.repo.Get(ctx, kindIncident, id, &inc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return inc, http.StatusNotFound, "Not Found"
		}
		return inc, http.StatusInternalServerError, err.Error()
	}

	now := store.NowUTC()
	actor := t.resolveActorLocked(ctx, r, ac)
	var eventsToDispatch []string

	if patch.Title != nil {
		title := strings.TrimSpace(*patch.Title)
		if title == "" {
			return inc, http.StatusBadRequest, "Title cannot be empty"
		}
		inc.Title = title
		inc.Description = title
		inc.Summary = fmt.Sprintf("[#%d] %s", inc.IncidentNumber, title)
	}

	if patch.Urgency != nil {
		u := strings.ToLower(strings.TrimSpace(*patch.Urgency))
		if u != "high" && u != "low" {
			return inc, http.StatusBadRequest, "Urgency must be 'high' or 'low'"
		}
		inc.Urgency = u
	}

	if patch.Resolution != nil {
		inc.Resolution = *patch.Resolution
	}

	if patch.EscalationPolicy != nil && strings.TrimSpace(patch.EscalationPolicy.ID) != "" {
		var ep EscalationPolicy
		if err := t.repo.Get(ctx, kindEscalationPolicy, strings.TrimSpace(patch.EscalationPolicy.ID), &ep); err != nil {
			return inc, http.StatusBadRequest, fmt.Sprintf("Escalation policy %q not found", patch.EscalationPolicy.ID)
		}
		inc.EscalationPolicy = t.escalationPolicyRef(ep)
	}

	if patch.EscalationLevel != nil {
		lvl := *patch.EscalationLevel
		if lvl < 1 {
			return inc, http.StatusBadRequest, "escalation_level must be >= 1"
		}
		inc.EscalationLevel = lvl
		if patch.Assignments == nil {
			var ep EscalationPolicy
			if err := t.repo.Get(ctx, kindEscalationPolicy, inc.EscalationPolicy.ID, &ep); err == nil {
				if lvlAssignments := t.assignmentsForLevel(ep, lvl, now); len(lvlAssignments) > 0 {
					inc.Assignments = lvlAssignments
				}
			}
		}
		_ = t.appendLogEntryLocked(ctx, inc, "escalate_log_entry", fmt.Sprintf("Escalated to level %d by %s", lvl, actor.Summary), &actor, &LogEntryChannel{Type: "api"}, nil)
		eventsToDispatch = append(eventsToDispatch, "incident.escalated")
	}

	if patch.Assignments != nil {
		newAssigns := make([]Assignment, 0, len(*patch.Assignments))
		assigneeRefs := make([]Reference, 0, len(*patch.Assignments))
		for _, a := range *patch.Assignments {
			at := a.At
			if at == "" {
				at = now
			}
			ref := t.enrichUserRefLocked(ctx, a.Assignee)
			newAssigns = append(newAssigns, Assignment{At: at, Assignee: ref})
			assigneeRefs = append(assigneeRefs, ref)
		}
		inc.Assignments = newAssigns
		_ = t.appendLogEntryLocked(ctx, inc, "assign_log_entry", fmt.Sprintf("Reassigned by %s", actor.Summary), &actor, &LogEntryChannel{Type: "api"}, assigneeRefs)
		eventsToDispatch = append(eventsToDispatch, "incident.reassigned")
	}

	if len(patch.Priority) > 0 {
		trimmed := strings.TrimSpace(string(patch.Priority))
		if trimmed == "null" {
			inc.Priority = nil
			_ = t.appendLogEntryLocked(ctx, inc, "priority_updated_log_entry", fmt.Sprintf("Priority cleared by %s", actor.Summary), &actor, &LogEntryChannel{Type: "api"}, nil)
			eventsToDispatch = append(eventsToDispatch, "incident.priority_updated")
		} else {
			var pref Reference
			if err := json.Unmarshal(patch.Priority, &pref); err != nil {
				return inc, http.StatusBadRequest, "Invalid priority object"
			}
			if strings.TrimSpace(pref.ID) != "" {
				var p Priority
				if err := t.repo.Get(ctx, kindPriority, strings.TrimSpace(pref.ID), &p); err == nil {
					inc.Priority = &p
				} else {
					inc.Priority = &Priority{
						ID:      strings.TrimSpace(pref.ID),
						Type:    "priority",
						Summary: pref.Summary,
						Name:    pref.Summary,
					}
				}
				_ = t.appendLogEntryLocked(ctx, inc, "priority_updated_log_entry", fmt.Sprintf("Priority updated to %s by %s", inc.Priority.Name, actor.Summary), &actor, &LogEntryChannel{Type: "api"}, nil)
				eventsToDispatch = append(eventsToDispatch, "incident.priority_updated")
			}
		}
	}

	if patch.Status != nil {
		newStatus := strings.ToLower(strings.TrimSpace(*patch.Status))
		if newStatus != "triggered" && newStatus != "acknowledged" && newStatus != "resolved" {
			return inc, http.StatusBadRequest, "Status must be 'triggered', 'acknowledged', or 'resolved'"
		}
		if newStatus != inc.Status {
			inc.Status = newStatus
			inc.LastStatusChangeAt = now
			inc.LastStatusChangeBy = &actor
			switch newStatus {
			case "acknowledged":
				inc.ResolvedAt = ""
				inc.Acknowledgements = append(inc.Acknowledgements, Acknowledgement{At: now, Acknowledger: actor})
				_ = t.appendLogEntryLocked(ctx, inc, "acknowledge_log_entry", fmt.Sprintf("Acknowledged by %s", actor.Summary), &actor, &LogEntryChannel{Type: "api"}, nil)
				eventsToDispatch = append(eventsToDispatch, "incident.acknowledged")
			case "resolved":
				inc.Acknowledgements = []Acknowledgement{}
				inc.ResolvedAt = now
				_ = t.appendLogEntryLocked(ctx, inc, "resolve_log_entry", fmt.Sprintf("Resolved by %s", actor.Summary), &actor, &LogEntryChannel{Type: "api"}, nil)
				eventsToDispatch = append(eventsToDispatch, "incident.resolved")
			case "triggered":
				inc.ResolvedAt = ""
				inc.Acknowledgements = []Acknowledgement{}
				_ = t.appendLogEntryLocked(ctx, inc, "trigger_log_entry", fmt.Sprintf("Re-triggered by %s", actor.Summary), &actor, &LogEntryChannel{Type: "api"}, nil)
				eventsToDispatch = append(eventsToDispatch, "incident.triggered")
			}
		}
	}

	inc.UpdatedAt = now
	if err := t.repo.Put(ctx, kindIncident, inc.ID, inc); err != nil {
		return inc, http.StatusInternalServerError, err.Error()
	}

	for _, ev := range eventsToDispatch {
		t.dispatchWebhookLocked(ctx, ev, inc, &actor)
	}
	return inc, http.StatusOK, ""
}

func (t *Twin) handleUpdateIncident(w http.ResponseWriter, r *http.Request, ac *authContext, id string) {
	var body struct {
		Incident *incidentUpdatePayload `json:"incident"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.Incident == nil {
		writeBadRequest(w, "Request body must contain an 'incident' object")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	inc, status, errMsg := t.applyIncidentUpdateLocked(ctx, r, ac, id, *body.Incident)
	if status == http.StatusNotFound {
		writeNotFound(w)
		return
	}
	if status == http.StatusBadRequest {
		writeBadRequest(w, errMsg)
		return
	}
	if status != http.StatusOK {
		saasutil.WriteJSON(w, status, map[string]any{"error": map[string]any{"message": errMsg}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"incident": inc})
}

func (t *Twin) handleBulkUpdateIncidents(w http.ResponseWriter, r *http.Request, ac *authContext) {
	var body struct {
		Incidents []incidentUpdatePayload `json:"incidents"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || len(body.Incidents) == 0 {
		writeBadRequest(w, "Request body must contain a non-empty 'incidents' array")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	updated := make([]Incident, 0, len(body.Incidents))
	for _, patch := range body.Incidents {
		if strings.TrimSpace(patch.ID) == "" {
			writeBadRequest(w, "Each incident update must include 'id'")
			return
		}
		inc, status, errMsg := t.applyIncidentUpdateLocked(ctx, r, ac, strings.TrimSpace(patch.ID), patch)
		if status == http.StatusNotFound {
			writeNotFound(w)
			return
		}
		if status == http.StatusBadRequest {
			writeBadRequest(w, errMsg)
			return
		}
		if status != http.StatusOK {
			saasutil.WriteJSON(w, status, map[string]any{"error": map[string]any{"message": errMsg}})
			return
		}
		updated = append(updated, inc)
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"incidents": updated})
}

func (t *Twin) handleListIncidentNotes(w http.ResponseWriter, r *http.Request, incID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var inc Incident
	if err := t.repo.Get(ctx, kindIncident, incID, &inc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	recs, err := t.repo.List(ctx, kindNote)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	notes := make([]IncidentNote, 0)
	prefix := incID + ":"
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var n IncidentNote
		if err := json.Unmarshal(rec.Payload, &n); err == nil {
			notes = append(notes, n)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"notes": notes})
}

func (t *Twin) handleCreateIncidentNote(w http.ResponseWriter, r *http.Request, ac *authContext, incID string) {
	var body struct {
		Note *struct {
			Content string `json:"content"`
		} `json:"note"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.Note == nil {
		writeBadRequest(w, "Request body must contain a 'note' object")
		return
	}
	content := strings.TrimSpace(body.Note.Content)
	if content == "" {
		writeBadRequest(w, "Note content is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var inc Incident
	if err := t.repo.Get(ctx, kindIncident, incID, &inc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	now := store.NowUTC()
	actor := t.resolveActorLocked(ctx, r, ac)
	note := IncidentNote{
		ID:         newPDID("PNOT"),
		IncidentID: inc.ID,
		User:       actor,
		Content:    content,
		CreatedAt:  now,
	}
	if err := t.repo.Put(ctx, kindNote, noteKey(inc.ID, note.ID), note); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	_ = t.appendLogEntryLocked(ctx, inc, "annotate_log_entry", fmt.Sprintf("Note added by %s: %s", actor.Summary, content), &actor, &LogEntryChannel{
		Type:    "note",
		Summary: content,
	}, nil)
	t.dispatchWebhookLocked(ctx, "incident.annotated", inc, &actor)

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"note": note})
}

func (t *Twin) handleListIncidentLogEntries(w http.ResponseWriter, r *http.Request, incID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var inc Incident
	if err := t.repo.Get(ctx, kindIncident, incID, &inc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	recs, err := t.repo.List(ctx, kindLogEntry)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	entries := make([]LogEntry, 0)
	prefix := incID + ":"
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var le LogEntry
		if err := json.Unmarshal(rec.Payload, &le); err == nil {
			entries = append(entries, le)
		}
	}

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(entries, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"log_entries": page,
		"limit":       limit,
		"offset":      offset,
		"more":        more,
		"total":       len(entries),
	})
}

// ---------- Services REST API v2 ----------

func (t *Twin) routeServices(w http.ResponseWriter, r *http.Request, _ *authContext, segs []string) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListServices(w, r)
		case http.MethodPost:
			t.handleCreateService(w, r)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		id := segs[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetService(w, r, id)
		case http.MethodPut:
			t.handleUpdateService(w, r, id)
		case http.MethodDelete:
			t.handleDeleteService(w, r, id)
		default:
			writeMethodNotAllowed(w)
		}
	case 3:
		if segs[2] == "integrations" && r.Method == http.MethodPost {
			t.handleCreateServiceIntegration(w, r, segs[1])
			return
		}
		writeNotFound(w)
	default:
		writeNotFound(w)
	}
}

func (t *Twin) handleListServices(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	all, err := t.listServicesLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	filtered := make([]Service, 0, len(all))
	for _, s := range all {
		if q != "" && !strings.Contains(strings.ToLower(s.Name), q) && !strings.Contains(strings.ToLower(s.Description), q) {
			continue
		}
		filtered = append(filtered, s)
	}

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"services": page,
		"limit":    limit,
		"offset":   offset,
		"more":     more,
		"total":    len(filtered),
	})
}

func (t *Twin) handleCreateService(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Service *struct {
			Name                   string     `json:"name"`
			Description            string     `json:"description"`
			Status                 string     `json:"status"`
			AlertCreation          string     `json:"alert_creation"`
			AutoResolveTimeout     *int       `json:"auto_resolve_timeout"`
			AcknowledgementTimeout *int       `json:"acknowledgement_timeout"`
			EscalationPolicy       *Reference `json:"escalation_policy"`
			IntegrationKey         string     `json:"integration_key"`
			RoutingKey             string     `json:"routing_key"`
		} `json:"service"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.Service == nil {
		writeBadRequest(w, "Request body must contain a 'service' object")
		return
	}
	req := body.Service
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeBadRequest(w, "Service name is required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	epID := DefaultEscalationPolicyID
	if req.EscalationPolicy != nil && strings.TrimSpace(req.EscalationPolicy.ID) != "" {
		epID = strings.TrimSpace(req.EscalationPolicy.ID)
	}
	var ep EscalationPolicy
	if err := t.repo.Get(ctx, kindEscalationPolicy, epID, &ep); err != nil {
		if req.EscalationPolicy != nil && strings.TrimSpace(req.EscalationPolicy.ID) != "" {
			writeBadRequest(w, fmt.Sprintf("Escalation policy %q not found", epID))
			return
		}
	}

	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status == "" {
		status = "active"
	}
	alertCreation := strings.TrimSpace(req.AlertCreation)
	if alertCreation == "" {
		alertCreation = "create_alerts_and_incidents"
	}

	rk := strings.TrimSpace(req.IntegrationKey)
	if rk == "" {
		rk = strings.TrimSpace(req.RoutingKey)
	}
	if rk == "" {
		rk = saasutil.RandomID("", 16)
	}

	now := store.NowUTC()
	id := newPDID("PSVC")
	intID := newPDID("PINT")
	epRef := Reference{ID: epID, Type: "escalation_policy_reference"}
	if ep.ID != "" {
		epRef = t.escalationPolicyRef(ep)
	}

	svc := Service{
		ID:                     id,
		Type:                   "service",
		Summary:                req.Name,
		Self:                   t.apiBaseURL() + "/services/" + id,
		HTMLURL:                t.webBaseURL() + "/service-directory/" + id,
		Name:                   req.Name,
		Description:            req.Description,
		Status:                 status,
		AlertCreation:          alertCreation,
		AutoResolveTimeout:     req.AutoResolveTimeout,
		AcknowledgementTimeout: req.AcknowledgementTimeout,
		EscalationPolicy:       epRef,
		IntegrationKey:         rk,
		RoutingKey:             rk,
		Integrations: []Integration{
			{
				ID:             intID,
				Type:           "events_api_v2_inbound_integration",
				Summary:        "Events API v2",
				Self:           t.apiBaseURL() + "/services/" + id + "/integrations/" + intID,
				HTMLURL:        t.webBaseURL() + "/services/" + id + "/integrations/" + intID,
				Name:           "Events API v2",
				IntegrationKey: rk,
				CreatedAt:      now,
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := t.repo.Put(ctx, kindService, svc.ID, svc); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"service": svc})
}

func (t *Twin) handleGetService(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var svc Service
	if err := t.repo.Get(ctx, kindService, id, &svc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"service": svc})
}

func (t *Twin) handleUpdateService(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Service *struct {
			Name                   *string    `json:"name"`
			Description            *string    `json:"description"`
			Status                 *string    `json:"status"`
			AlertCreation          *string    `json:"alert_creation"`
			AutoResolveTimeout     *int       `json:"auto_resolve_timeout"`
			AcknowledgementTimeout *int       `json:"acknowledgement_timeout"`
			EscalationPolicy       *Reference `json:"escalation_policy"`
			IntegrationKey         *string    `json:"integration_key"`
			RoutingKey             *string    `json:"routing_key"`
		} `json:"service"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.Service == nil {
		writeBadRequest(w, "Request body must contain a 'service' object")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var svc Service
	if err := t.repo.Get(ctx, kindService, id, &svc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	req := body.Service
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeBadRequest(w, "Service name cannot be empty")
			return
		}
		svc.Name = name
		svc.Summary = name
	}
	if req.Description != nil {
		svc.Description = *req.Description
	}
	if req.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*req.Status))
		switch st {
		case "active", "warning", "critical", "maintenance", "disabled":
			svc.Status = st
		default:
			writeBadRequest(w, "Invalid service status")
			return
		}
	}
	if req.AlertCreation != nil {
		svc.AlertCreation = *req.AlertCreation
	}
	if req.AutoResolveTimeout != nil {
		svc.AutoResolveTimeout = req.AutoResolveTimeout
	}
	if req.AcknowledgementTimeout != nil {
		svc.AcknowledgementTimeout = req.AcknowledgementTimeout
	}
	if req.EscalationPolicy != nil && strings.TrimSpace(req.EscalationPolicy.ID) != "" {
		var ep EscalationPolicy
		if err := t.repo.Get(ctx, kindEscalationPolicy, strings.TrimSpace(req.EscalationPolicy.ID), &ep); err != nil {
			writeBadRequest(w, fmt.Sprintf("Escalation policy %q not found", req.EscalationPolicy.ID))
			return
		}
		svc.EscalationPolicy = t.escalationPolicyRef(ep)
	}
	if req.IntegrationKey != nil && strings.TrimSpace(*req.IntegrationKey) != "" {
		rk := strings.TrimSpace(*req.IntegrationKey)
		svc.IntegrationKey = rk
		svc.RoutingKey = rk
		if len(svc.Integrations) > 0 {
			svc.Integrations[0].IntegrationKey = rk
		}
	} else if req.RoutingKey != nil && strings.TrimSpace(*req.RoutingKey) != "" {
		rk := strings.TrimSpace(*req.RoutingKey)
		svc.IntegrationKey = rk
		svc.RoutingKey = rk
		if len(svc.Integrations) > 0 {
			svc.Integrations[0].IntegrationKey = rk
		}
	}

	svc.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(ctx, kindService, svc.ID, svc); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"service": svc})
}

func (t *Twin) handleDeleteService(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	deleted, err := t.repo.Delete(ctx, kindService, id)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	if !deleted {
		writeNotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleCreateServiceIntegration(w http.ResponseWriter, r *http.Request, svcID string) {
	var body struct {
		Integration *struct {
			Type           string `json:"type"`
			Name           string `json:"name"`
			IntegrationKey string `json:"integration_key"`
		} `json:"integration"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.Integration == nil {
		writeBadRequest(w, "Request body must contain an 'integration' object")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var svc Service
	if err := t.repo.Get(ctx, kindService, svcID, &svc); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	req := body.Integration
	iType := strings.TrimSpace(req.Type)
	if iType == "" {
		iType = "events_api_v2_inbound_integration"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Events API v2"
	}
	key := strings.TrimSpace(req.IntegrationKey)
	if key == "" {
		key = saasutil.RandomID("", 16)
	}
	intID := newPDID("PINT")
	svcRef := t.serviceRef(svc)
	integration := Integration{
		ID:             intID,
		Type:           iType,
		Summary:        name,
		Self:           t.apiBaseURL() + "/services/" + svc.ID + "/integrations/" + intID,
		HTMLURL:        t.webBaseURL() + "/services/" + svc.ID + "/integrations/" + intID,
		Name:           name,
		IntegrationKey: key,
		Service:        &svcRef,
		CreatedAt:      store.NowUTC(),
	}
	svc.Integrations = append(svc.Integrations, integration)
	svc.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(ctx, kindService, svc.ID, svc); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"integration": integration})
}

// ---------- Users REST API v2 ----------

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, ac *authContext, segs []string) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListUsers(w, r)
		case http.MethodPost:
			t.handleCreateUser(w, r)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		if segs[1] == "me" {
			if r.Method == http.MethodGet {
				t.handleGetCurrentUser(w, r, ac)
				return
			}
			writeMethodNotAllowed(w)
			return
		}
		id := segs[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetUser(w, r, id)
		case http.MethodPut:
			t.handleUpdateUser(w, r, id)
		case http.MethodDelete:
			t.handleDeleteUser(w, r, id)
		default:
			writeMethodNotAllowed(w)
		}
	default:
		writeNotFound(w)
	}
}

func (t *Twin) handleGetCurrentUser(w http.ResponseWriter, r *http.Request, ac *authContext) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	u := t.resolveAuthUserLocked(ctx, ac)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (t *Twin) handleListUsers(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	all, err := t.listUsersLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	filtered := make([]User, 0, len(all))
	for _, u := range all {
		if q != "" && !strings.Contains(strings.ToLower(u.Name), q) && !strings.Contains(strings.ToLower(u.Email), q) {
			continue
		}
		filtered = append(filtered, u)
	}

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"users":  page,
		"limit":  limit,
		"offset": offset,
		"more":   more,
		"total":  len(filtered),
	})
}

func (t *Twin) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		User *struct {
			Name        string `json:"name"`
			Email       string `json:"email"`
			Role        string `json:"role"`
			TimeZone    string `json:"time_zone"`
			Color       string `json:"color"`
			JobTitle    string `json:"job_title"`
			Description string `json:"description"`
		} `json:"user"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.User == nil {
		writeBadRequest(w, "Request body must contain a 'user' object")
		return
	}
	req := body.User
	req.Name = strings.TrimSpace(req.Name)
	req.Email = strings.TrimSpace(req.Email)
	if req.Name == "" || req.Email == "" {
		writeBadRequest(w, "User name and email are required")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	if _, exists := t.findUserByEmailLocked(ctx, req.Email); exists {
		writeBadRequest(w, "Email has already been taken")
		return
	}

	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "user"
	}
	tz := strings.TrimSpace(req.TimeZone)
	if tz == "" {
		tz = "UTC"
	}

	now := store.NowUTC()
	id := newPDID("PUSR")
	u := User{
		ID:          id,
		Type:        "user",
		Summary:     req.Name,
		Self:        t.apiBaseURL() + "/users/" + id,
		HTMLURL:     t.webBaseURL() + "/users/" + id,
		Name:        req.Name,
		Email:       req.Email,
		TimeZone:    tz,
		Color:       req.Color,
		Role:        role,
		JobTitle:    req.JobTitle,
		Description: req.Description,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (t *Twin) handleGetUser(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var u User
	if err := t.repo.Get(ctx, kindUser, id, &u); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (t *Twin) handleUpdateUser(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		User *struct {
			Name        *string `json:"name"`
			Email       *string `json:"email"`
			Role        *string `json:"role"`
			TimeZone    *string `json:"time_zone"`
			Color       *string `json:"color"`
			JobTitle    *string `json:"job_title"`
			Description *string `json:"description"`
		} `json:"user"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.User == nil {
		writeBadRequest(w, "Request body must contain a 'user' object")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var u User
	if err := t.repo.Get(ctx, kindUser, id, &u); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	req := body.User
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		u.Name = strings.TrimSpace(*req.Name)
		u.Summary = u.Name
	}
	if req.Email != nil && strings.TrimSpace(*req.Email) != "" {
		u.Email = strings.TrimSpace(*req.Email)
	}
	if req.Role != nil && strings.TrimSpace(*req.Role) != "" {
		u.Role = strings.TrimSpace(*req.Role)
	}
	if req.TimeZone != nil && strings.TrimSpace(*req.TimeZone) != "" {
		u.TimeZone = strings.TrimSpace(*req.TimeZone)
	}
	if req.Color != nil {
		u.Color = *req.Color
	}
	if req.JobTitle != nil {
		u.JobTitle = *req.JobTitle
	}
	if req.Description != nil {
		u.Description = *req.Description
	}
	u.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(ctx, kindUser, u.ID, u); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (t *Twin) handleDeleteUser(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	deleted, err := t.repo.Delete(ctx, kindUser, id)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	if !deleted {
		writeNotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- Escalation Policies REST API v2 ----------

func (t *Twin) routeEscalationPolicies(w http.ResponseWriter, r *http.Request, _ *authContext, segs []string) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListEscalationPolicies(w, r)
		case http.MethodPost:
			t.handleCreateEscalationPolicy(w, r)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		id := segs[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetEscalationPolicy(w, r, id)
		case http.MethodPut:
			t.handleUpdateEscalationPolicy(w, r, id)
		case http.MethodDelete:
			t.handleDeleteEscalationPolicy(w, r, id)
		default:
			writeMethodNotAllowed(w)
		}
	default:
		writeNotFound(w)
	}
}

func (t *Twin) handleListEscalationPolicies(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	all, err := t.listEscalationPoliciesLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	userIDs := toExactSet(queryArray(r, "user_ids"))

	filtered := make([]EscalationPolicy, 0, len(all))
	for _, ep := range all {
		if q != "" && !strings.Contains(strings.ToLower(ep.Name), q) && !strings.Contains(strings.ToLower(ep.Description), q) {
			continue
		}
		if len(userIDs) > 0 {
			matched := false
			for _, rule := range ep.EscalationRules {
				for _, tgt := range rule.Targets {
					if userIDs[tgt.ID] {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, ep)
	}

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"escalation_policies": page,
		"limit":               limit,
		"offset":              offset,
		"more":                more,
		"total":               len(filtered),
	})
}

func (t *Twin) handleCreateEscalationPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EscalationPolicy *struct {
			Name            string           `json:"name"`
			Description     string           `json:"description"`
			NumLoops        int              `json:"num_loops"`
			EscalationRules []EscalationRule `json:"escalation_rules"`
		} `json:"escalation_policy"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.EscalationPolicy == nil {
		writeBadRequest(w, "Request body must contain an 'escalation_policy' object")
		return
	}
	req := body.EscalationPolicy
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeBadRequest(w, "Escalation policy name is required")
		return
	}
	if len(req.EscalationRules) == 0 {
		writeBadRequest(w, "Escalation policy must have at least one escalation rule")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	rules := make([]EscalationRule, 0, len(req.EscalationRules))
	for _, rule := range req.EscalationRules {
		if len(rule.Targets) == 0 {
			writeBadRequest(w, "Each escalation rule must have at least one target")
			return
		}
		if rule.ID == "" {
			rule.ID = newPDID("PRUL")
		}
		if rule.EscalationDelayInMinutes <= 0 {
			rule.EscalationDelayInMinutes = 30
		}
		for i := range rule.Targets {
			rule.Targets[i] = t.enrichUserRefLocked(ctx, rule.Targets[i])
		}
		rules = append(rules, rule)
	}

	now := store.NowUTC()
	id := newPDID("PESP")
	ep := EscalationPolicy{
		ID:              id,
		Type:            "escalation_policy",
		Summary:         req.Name,
		Self:            t.apiBaseURL() + "/escalation_policies/" + id,
		HTMLURL:         t.webBaseURL() + "/escalation_policies/" + id,
		Name:            req.Name,
		Description:     req.Description,
		NumLoops:        req.NumLoops,
		EscalationRules: rules,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := t.repo.Put(ctx, kindEscalationPolicy, ep.ID, ep); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"escalation_policy": ep})
}

func (t *Twin) handleGetEscalationPolicy(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var ep EscalationPolicy
	if err := t.repo.Get(ctx, kindEscalationPolicy, id, &ep); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"escalation_policy": ep})
}

func (t *Twin) handleUpdateEscalationPolicy(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		EscalationPolicy *struct {
			Name            *string           `json:"name"`
			Description     *string           `json:"description"`
			NumLoops        *int              `json:"num_loops"`
			EscalationRules *[]EscalationRule `json:"escalation_rules"`
		} `json:"escalation_policy"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.EscalationPolicy == nil {
		writeBadRequest(w, "Request body must contain an 'escalation_policy' object")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var ep EscalationPolicy
	if err := t.repo.Get(ctx, kindEscalationPolicy, id, &ep); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	req := body.EscalationPolicy
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		ep.Name = strings.TrimSpace(*req.Name)
		ep.Summary = ep.Name
	}
	if req.Description != nil {
		ep.Description = *req.Description
	}
	if req.NumLoops != nil {
		ep.NumLoops = *req.NumLoops
	}
	if req.EscalationRules != nil {
		if len(*req.EscalationRules) == 0 {
			writeBadRequest(w, "Escalation policy must have at least one escalation rule")
			return
		}
		rules := make([]EscalationRule, 0, len(*req.EscalationRules))
		for _, rule := range *req.EscalationRules {
			if rule.ID == "" {
				rule.ID = newPDID("PRUL")
			}
			if rule.EscalationDelayInMinutes <= 0 {
				rule.EscalationDelayInMinutes = 30
			}
			for i := range rule.Targets {
				rule.Targets[i] = t.enrichUserRefLocked(ctx, rule.Targets[i])
			}
			rules = append(rules, rule)
		}
		ep.EscalationRules = rules
	}
	ep.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(ctx, kindEscalationPolicy, ep.ID, ep); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"escalation_policy": ep})
}

func (t *Twin) handleDeleteEscalationPolicy(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	deleted, err := t.repo.Delete(ctx, kindEscalationPolicy, id)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	if !deleted {
		writeNotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- On-Calls & Priorities ----------

func (t *Twin) handleListOnCalls(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	var all []OnCall

	// Include explicitly seeded on-calls first if any exist.
	recs, err := t.repo.List(ctx, kindOnCall)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	explicitKeys := make(map[string]bool)
	for _, rec := range recs {
		var oc OnCall
		if err := json.Unmarshal(rec.Payload, &oc); err == nil {
			all = append(all, oc)
			explicitKeys[fmt.Sprintf("%s:%d:%s", oc.EscalationPolicy.ID, oc.EscalationLevel, oc.User.ID)] = true
		}
	}

	// Derive live on-calls from all escalation policies.
	eps, err := t.listEscalationPoliciesLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	for _, ep := range eps {
		epRef := t.escalationPolicyRef(ep)
		for idx, rule := range ep.EscalationRules {
			lvl := idx + 1
			for _, tgt := range rule.Targets {
				if tgt.Type != "" && tgt.Type != "user_reference" && tgt.Type != "user" {
					continue
				}
				uRef := t.enrichUserRefLocked(ctx, tgt)
				k := fmt.Sprintf("%s:%d:%s", ep.ID, lvl, uRef.ID)
				if explicitKeys[k] {
					continue
				}
				all = append(all, OnCall{
					EscalationPolicy: epRef,
					EscalationLevel:  lvl,
					Schedule:         nil,
					User:             uRef,
					Start:            nil,
					End:              nil,
				})
			}
		}
	}

	epIDs := toExactSet(queryArray(r, "escalation_policy_ids"))
	userIDs := toExactSet(queryArray(r, "user_ids"))
	schedIDs := toExactSet(queryArray(r, "schedule_ids"))
	earliest := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("earliest")), "true")

	filtered := make([]OnCall, 0, len(all))
	for _, oc := range all {
		if len(epIDs) > 0 && !epIDs[oc.EscalationPolicy.ID] {
			continue
		}
		if len(userIDs) > 0 && !userIDs[oc.User.ID] {
			continue
		}
		if len(schedIDs) > 0 {
			if oc.Schedule == nil || !schedIDs[oc.Schedule.ID] {
				continue
			}
		}
		filtered = append(filtered, oc)
	}

	if earliest {
		minLevel := make(map[string]int)
		for _, oc := range filtered {
			k := oc.EscalationPolicy.ID + ":" + oc.User.ID
			if cur, ok := minLevel[k]; !ok || oc.EscalationLevel < cur {
				minLevel[k] = oc.EscalationLevel
			}
		}
		dedup := make([]OnCall, 0, len(filtered))
		seen := make(map[string]bool)
		for _, oc := range filtered {
			k := oc.EscalationPolicy.ID + ":" + oc.User.ID
			if oc.EscalationLevel == minLevel[k] && !seen[k] {
				seen[k] = true
				dedup = append(dedup, oc)
			}
		}
		filtered = dedup
	}

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"oncalls": page,
		"limit":   limit,
		"offset":  offset,
		"more":    more,
		"total":   len(filtered),
	})
}

func (t *Twin) handleListPriorities(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	recs, err := t.repo.List(ctx, kindPriority)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	out := make([]Priority, 0, len(recs))
	for _, rec := range recs {
		var p Priority
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Order > out[j].Order })

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(out, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"priorities": page,
		"limit":      limit,
		"offset":     offset,
		"more":       more,
		"total":      len(out),
	})
}

// ---------- Webhook Subscriptions (v3) ----------

func (t *Twin) routeWebhookSubscriptions(w http.ResponseWriter, r *http.Request, _ *authContext, segs []string) {
	switch len(segs) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhookSubscriptions(w, r)
		case http.MethodPost:
			t.handleCreateWebhookSubscription(w, r)
		default:
			writeMethodNotAllowed(w)
		}
	case 2:
		id := segs[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhookSubscription(w, r, id)
		case http.MethodPut:
			t.handleUpdateWebhookSubscription(w, r, id)
		case http.MethodDelete:
			t.handleDeleteWebhookSubscription(w, r, id)
		default:
			writeMethodNotAllowed(w)
		}
	default:
		writeNotFound(w)
	}
}

func (t *Twin) handleListWebhookSubscriptions(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	all, err := t.listWebhookSubscriptionsLocked(ctx)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	filterType := strings.TrimSpace(r.URL.Query().Get("filter_type"))
	filterID := strings.TrimSpace(r.URL.Query().Get("filter_id"))
	filtered := make([]WebhookSubscription, 0, len(all))
	for _, sub := range all {
		if filterType != "" && sub.Filter.Type != filterType {
			continue
		}
		if filterID != "" && sub.Filter.ID != filterID {
			continue
		}
		filtered = append(filtered, sub)
	}

	limit := saasutil.IntQuery(r, "limit", 25, 100)
	offset := saasutil.IntQuery(r, "offset", 0, 0)
	page, more := saasutil.PaginateSlice(filtered, offset, limit)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"webhook_subscriptions": page,
		"limit":                 limit,
		"offset":                offset,
		"more":                  more,
		"total":                 len(filtered),
	})
}

func (t *Twin) handleCreateWebhookSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WebhookSubscription *struct {
			Description    string                 `json:"description"`
			Events         []string               `json:"events"`
			Filter         *WebhookFilter         `json:"filter"`
			DeliveryMethod *WebhookDeliveryMethod `json:"delivery_method"`
			Active         *bool                  `json:"active"`
			Secret         string                 `json:"secret"`
		} `json:"webhook_subscription"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.WebhookSubscription == nil {
		writeBadRequest(w, "Request body must contain a 'webhook_subscription' object")
		return
	}
	req := body.WebhookSubscription
	if req.DeliveryMethod == nil || strings.TrimSpace(req.DeliveryMethod.URL) == "" {
		writeBadRequest(w, "delivery_method.url is required")
		return
	}
	if len(req.Events) == 0 {
		writeBadRequest(w, "events must contain at least one event type")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	now := store.NowUTC()
	id := newPDID("PWEB")
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	filter := WebhookFilter{Type: "account_reference"}
	if req.Filter != nil && strings.TrimSpace(req.Filter.Type) != "" {
		filter = *req.Filter
	}
	dm := *req.DeliveryMethod
	if strings.TrimSpace(dm.Type) == "" {
		dm.Type = "http_delivery_method"
	}
	dm.URL = strings.TrimSpace(dm.URL)
	if dm.ID == "" {
		dm.ID = newPDID("PDLM")
	}
	if dm.Secret == "" {
		dm.Secret = strings.TrimSpace(req.Secret)
	}
	if dm.Secret == "" {
		dm.Secret = saasutil.RandomID("pd_whsec_", 16)
	}

	sub := WebhookSubscription{
		ID:             id,
		Type:           "webhook_subscription",
		Summary:        req.Description,
		Self:           t.apiBaseURL() + "/webhook_subscriptions/" + id,
		Description:    req.Description,
		Events:         req.Events,
		Filter:         filter,
		DeliveryMethod: dm,
		Active:         active,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := t.repo.Put(ctx, kindWebhookSubscription, sub.ID, sub); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"webhook_subscription": sub})
}

func (t *Twin) handleGetWebhookSubscription(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var sub WebhookSubscription
	if err := t.repo.Get(ctx, kindWebhookSubscription, id, &sub); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhook_subscription": sub})
}

func (t *Twin) handleUpdateWebhookSubscription(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		WebhookSubscription *struct {
			Description    *string                `json:"description"`
			Events         *[]string              `json:"events"`
			Filter         *WebhookFilter         `json:"filter"`
			DeliveryMethod *WebhookDeliveryMethod `json:"delivery_method"`
			Active         *bool                  `json:"active"`
		} `json:"webhook_subscription"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil || body.WebhookSubscription == nil {
		writeBadRequest(w, "Request body must contain a 'webhook_subscription' object")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	var sub WebhookSubscription
	if err := t.repo.Get(ctx, kindWebhookSubscription, id, &sub); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}

	req := body.WebhookSubscription
	if req.Description != nil {
		sub.Description = *req.Description
		sub.Summary = *req.Description
	}
	if req.Events != nil {
		if len(*req.Events) == 0 {
			writeBadRequest(w, "events must contain at least one event type")
			return
		}
		sub.Events = *req.Events
	}
	if req.Filter != nil && strings.TrimSpace(req.Filter.Type) != "" {
		sub.Filter = *req.Filter
	}
	if req.DeliveryMethod != nil {
		dm := *req.DeliveryMethod
		if dm.Type == "" {
			dm.Type = sub.DeliveryMethod.Type
		}
		if dm.ID == "" {
			dm.ID = sub.DeliveryMethod.ID
		}
		if dm.URL == "" {
			dm.URL = sub.DeliveryMethod.URL
		}
		if dm.Secret == "" {
			dm.Secret = sub.DeliveryMethod.Secret
		}
		sub.DeliveryMethod = dm
	}
	if req.Active != nil {
		sub.Active = *req.Active
	}
	sub.UpdatedAt = store.NowUTC()
	if err := t.repo.Put(ctx, kindWebhookSubscription, sub.ID, sub); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"webhook_subscription": sub})
}

func (t *Twin) handleDeleteWebhookSubscription(w http.ResponseWriter, r *http.Request, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	deleted, err := t.repo.Delete(ctx, kindWebhookSubscription, id)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": map[string]any{"message": err.Error()}})
		return
	}
	if !deleted {
		writeNotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) dispatchWebhookLocked(ctx context.Context, eventType string, inc Incident, agent *Reference) {
	subs, err := t.listWebhookSubscriptionsLocked(ctx)
	if err != nil || len(subs) == 0 {
		return
	}

	eventID := store.NewUUIDv7()
	envelope := WebhookV3Envelope{
		Event: WebhookV3Event{
			ID:           eventID,
			EventType:    eventType,
			ResourceType: "incident",
			OccurredAt:   store.NowUTC(),
			Agent:        agent,
			Client:       nil,
			Data:         inc,
		},
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return
	}

	for _, sub := range subs {
		if !sub.Active || sub.DeliveryMethod.URL == "" {
			continue
		}
		if !eventMatches(sub.Events, eventType) {
			continue
		}
		if sub.Filter.Type == "service_reference" && sub.Filter.ID != "" && sub.Filter.ID != inc.Service.ID {
			continue
		}
		headers := map[string]string{
			"X-Webhook-Id":            eventID,
			"X-PagerDuty-Event-Type":  eventType,
			"X-PagerDuty-Signature":   "v1=" + saasutil.HMACSHA256Hex(sub.DeliveryMethod.Secret, payload),
		}
		for _, ch := range sub.DeliveryMethod.CustomHeaders {
			if strings.TrimSpace(ch.Name) != "" {
				headers[ch.Name] = ch.Value
			}
		}
		t.webhooks.DispatchAsync(sub.ID, eventType, sub.DeliveryMethod.URL, payload, headers)
	}
}

func eventMatches(subscribed []string, eventType string) bool {
	for _, ev := range subscribed {
		if ev == "*" || ev == eventType {
			return true
		}
	}
	return false
}

// ---------- Internal Repo Helpers ----------

func noteKey(incID, noteID string) string {
	return incID + ":" + noteID
}

func logEntryKey(incID, logID string) string {
	return incID + ":" + logID
}

func (t *Twin) appendLogEntryLocked(ctx context.Context, inc Incident, entryType, summary string, agent *Reference, channel *LogEntryChannel, assignees []Reference) error {
	id := store.NewUUIDv7()
	incRef := t.incidentRef(inc)
	svcRef := inc.Service
	le := LogEntry{
		ID:         id,
		Type:       entryType,
		Summary:    summary,
		Self:       t.apiBaseURL() + "/log_entries/" + id,
		HTMLURL:    inc.HTMLURL,
		CreatedAt:  store.NowUTC(),
		Agent:      agent,
		Channel:    channel,
		Service:    &svcRef,
		Incident:   &incRef,
		IncidentID: inc.ID,
		Assignees:  assignees,
	}
	return t.repo.Put(ctx, kindLogEntry, logEntryKey(inc.ID, id), le)
}

func (t *Twin) enrichUserRefLocked(ctx context.Context, ref Reference) Reference {
	if ref.Type == "" {
		ref.Type = "user_reference"
	}
	if ref.ID == "" {
		return ref
	}
	var u User
	if err := t.repo.Get(ctx, kindUser, ref.ID, &u); err == nil {
		return t.userRef(u)
	}
	return ref
}

func (t *Twin) assignmentsForLevel(ep EscalationPolicy, level int, at string) []Assignment {
	if len(ep.EscalationRules) == 0 {
		return []Assignment{}
	}
	idx := level - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(ep.EscalationRules) {
		idx = len(ep.EscalationRules) - 1
	}
	rule := ep.EscalationRules[idx]
	out := make([]Assignment, 0, len(rule.Targets))
	for _, tgt := range rule.Targets {
		out = append(out, Assignment{
			At:       at,
			Assignee: tgt,
		})
	}
	return out
}

func (t *Twin) listUsersLocked(ctx context.Context) ([]User, error) {
	recs, err := t.repo.List(ctx, kindUser)
	if err != nil {
		return nil, err
	}
	out := make([]User, 0, len(recs))
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			out = append(out, u)
		}
	}
	return out, nil
}

func (t *Twin) findUserByEmailLocked(ctx context.Context, email string) (User, bool) {
	users, err := t.listUsersLocked(ctx)
	if err != nil {
		return User{}, false
	}
	for _, u := range users {
		if strings.EqualFold(u.Email, email) {
			return u, true
		}
	}
	return User{}, false
}

func (t *Twin) listEscalationPoliciesLocked(ctx context.Context) ([]EscalationPolicy, error) {
	recs, err := t.repo.List(ctx, kindEscalationPolicy)
	if err != nil {
		return nil, err
	}
	out := make([]EscalationPolicy, 0, len(recs))
	for _, rec := range recs {
		var ep EscalationPolicy
		if err := json.Unmarshal(rec.Payload, &ep); err == nil {
			out = append(out, ep)
		}
	}
	return out, nil
}

func (t *Twin) listServicesLocked(ctx context.Context) ([]Service, error) {
	recs, err := t.repo.List(ctx, kindService)
	if err != nil {
		return nil, err
	}
	out := make([]Service, 0, len(recs))
	for _, rec := range recs {
		var svc Service
		if err := json.Unmarshal(rec.Payload, &svc); err == nil {
			out = append(out, svc)
		}
	}
	return out, nil
}

func (t *Twin) findServiceByRoutingKeyLocked(ctx context.Context, routingKey string) (Service, bool) {
	svcs, err := t.listServicesLocked(ctx)
	if err != nil {
		return Service{}, false
	}
	for _, svc := range svcs {
		if svc.Status == "disabled" {
			continue
		}
		if svc.IntegrationKey == routingKey || svc.RoutingKey == routingKey {
			return svc, true
		}
		for _, in := range svc.Integrations {
			if in.IntegrationKey == routingKey {
				return svc, true
			}
		}
	}
	return Service{}, false
}

func (t *Twin) listIncidentsLocked(ctx context.Context) ([]Incident, error) {
	recs, err := t.repo.List(ctx, kindIncident)
	if err != nil {
		return nil, err
	}
	out := make([]Incident, 0, len(recs))
	for _, rec := range recs {
		var inc Incident
		if err := json.Unmarshal(rec.Payload, &inc); err == nil {
			out = append(out, inc)
		}
	}
	return out, nil
}

func (t *Twin) findOpenIncidentByDedupKeyLocked(ctx context.Context, serviceID, dedupKey string) (Incident, bool) {
	incs, err := t.listIncidentsLocked(ctx)
	if err != nil {
		return Incident{}, false
	}
	for _, inc := range incs {
		if inc.Status == "resolved" {
			continue
		}
		if inc.IncidentKey == dedupKey && (serviceID == "" || inc.Service.ID == serviceID) {
			return inc, true
		}
	}
	return Incident{}, false
}

func (t *Twin) listWebhookSubscriptionsLocked(ctx context.Context) ([]WebhookSubscription, error) {
	recs, err := t.repo.List(ctx, kindWebhookSubscription)
	if err != nil {
		return nil, err
	}
	out := make([]WebhookSubscription, 0, len(recs))
	for _, rec := range recs {
		var sub WebhookSubscription
		if err := json.Unmarshal(rec.Payload, &sub); err == nil {
			out = append(out, sub)
		}
	}
	return out, nil
}

// ---------- Query Parsing Utilities ----------

func queryArray(r *http.Request, name string) []string {
	q := r.URL.Query()
	var vals []string
	for _, key := range []string{name + "[]", name} {
		for _, raw := range q[key] {
			for _, part := range strings.Split(raw, ",") {
				p := strings.TrimSpace(part)
				if p != "" {
					vals = append(vals, p)
				}
			}
		}
	}
	return vals
}

func toLowerSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[strings.ToLower(it)] = true
	}
	return m
}

func toExactSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

func parseOptionalTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return ts
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(n, 0).UTC()
	}
	return time.Time{}
}
