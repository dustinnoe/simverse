package calendly

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

const (
	// DefaultPAT is the built-in Calendly Personal Access Token accepted by the twin.
	DefaultPAT = "eyJraWQi.simverse_calendly_pat"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client_id.
	DefaultOAuthClientID = "simverse-calendly-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client_secret.
	DefaultOAuthClientSecret = "simverse-calendly-secret"

	// DefaultOrganizationUUID is the default Calendly organization UUID.
	DefaultOrganizationUUID = "00000000-0000-4000-8000-000000000001"
	// DefaultUserUUID is the default authenticated Calendly user UUID.
	DefaultUserUUID = "00000000-0000-4000-8000-000000000010"
	// DefaultUserName is the default Calendly user display name.
	DefaultUserName = "Simverse User"
	// DefaultUserSlug is the default Calendly user URL slug.
	DefaultUserSlug = "simverse-user"
	// DefaultUserEmail is the default Calendly user email address.
	DefaultUserEmail = "simverse@example.com"
	// DefaultEventTypeUUID is the built-in default 30-minute event type UUID.
	DefaultEventTypeUUID = "00000000-0000-4000-8000-000000000100"
)

var allowedWebhookEvents = map[string]bool{
	"invitee.created":                 true,
	"invitee.canceled":                true,
	"invitee_no_show.created":         true,
	"invitee_no_show.deleted":         true,
	"routing_form_submission.created": true,
}

// Twin implements the Calendly REST API v2 SaaS twin
// (calendly.<tld>, api.calendly.<tld>, auth.calendly.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
}

func defaultCredentials() []saasutil.Credential {
	return []saasutil.Credential{
		{
			ID:       "default-calendly-pat",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultPAT,
			Owner:    DefaultUserUUID,
			Email:    DefaultUserEmail,
			TenantID: DefaultOrganizationUUID,
			Metadata: map[string]string{
				"user_uuid": DefaultUserUUID,
				"user_name": DefaultUserName,
				"org_uuid":  DefaultOrganizationUUID,
			},
		},
		{
			ID:           "default-calendly-oauth-client",
			Kind:         saasutil.AuthKindOAuthClient,
			ClientID:     DefaultOAuthClientID,
			ClientSecret: DefaultOAuthClientSecret,
			Owner:        DefaultUserUUID,
			Email:        DefaultUserEmail,
			TenantID:     DefaultOrganizationUUID,
			Metadata: map[string]string{
				"user_uuid": DefaultUserUUID,
				"user_name": DefaultUserName,
				"org_uuid":  DefaultOrganizationUUID,
			},
		},
	}
}

func (t *Twin) defaultUser() User {
	return User{
		URI:                 t.userURI(DefaultUserUUID),
		Name:                DefaultUserName,
		Slug:                DefaultUserSlug,
		Email:               DefaultUserEmail,
		SchedulingURL:       fmt.Sprintf("%s/%s", t.webBase(), DefaultUserSlug),
		Timezone:            "UTC",
		AvatarURL:           nil,
		CreatedAt:           "2026-01-01T00:00:00.000000Z",
		UpdatedAt:           "2026-01-01T00:00:00.000000Z",
		CurrentOrganization: t.orgURI(DefaultOrganizationUUID),
		ResourceType:        "User",
	}
}

func (t *Twin) defaultEventType() EventType {
	desc := "Standard 30-minute meeting"
	return EventType{
		URI:              t.eventTypeURI(DefaultEventTypeUUID),
		Name:             "30 Minute Meeting",
		Active:           true,
		BookingMethod:    "instant",
		Slug:             "30min",
		SchedulingURL:    fmt.Sprintf("%s/%s/30min", t.webBase(), DefaultUserSlug),
		Duration:         30,
		Kind:             "solo",
		PoolingType:      nil,
		Type:             "StandardEventType",
		Color:            "#8247f5",
		CreatedAt:        "2026-01-01T00:00:00.000000Z",
		UpdatedAt:        "2026-01-01T00:00:00.000000Z",
		InternalNote:     nil,
		DescriptionPlain: &desc,
		DescriptionHTML:  strPtr("<p>" + desc + "</p>"),
		Profile: Profile{
			Type:  "User",
			Name:  DefaultUserName,
			Owner: t.userURI(DefaultUserUUID),
		},
		Secret:       false,
		Organization: t.orgURI(DefaultOrganizationUUID),
	}
}

// New creates a new Calendly SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("calendly")
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaultCredentials()),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "calendly" }

// Hostnames returns the virtual hostnames routed to the Calendly twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"calendly." + t.tld,
		"api.calendly." + t.tld,
		"auth.calendly." + t.tld,
	}
}

// Handler returns the HTTP handler for the Calendly twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Calendly records, returning the twin to built-in defaults.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.repo.ClearTwin(ctx)
}

// Seed populates initial Calendly credentials, users, event types, scheduled events, invitees, and webhook subscriptions.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed calendly auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedUser struct {
		UUID                string  `json:"uuid"`
		ID                  string  `json:"id"`
		Name                string  `json:"name"`
		Slug                string  `json:"slug"`
		Email               string  `json:"email"`
		Timezone            string  `json:"timezone"`
		AvatarURL           *string `json:"avatar_url"`
		Organization        string  `json:"organization"`
		CurrentOrganization string  `json:"current_organization"`
		CreatedAt           string  `json:"created_at"`
		UpdatedAt           string  `json:"updated_at"`
	}
	type seedEventType struct {
		UUID             string  `json:"uuid"`
		ID               string  `json:"id"`
		Name             string  `json:"name"`
		Slug             string  `json:"slug"`
		Active           *bool   `json:"active"`
		Duration         int     `json:"duration"`
		Kind             string  `json:"kind"`
		Type             string  `json:"type"`
		Color            string  `json:"color"`
		DescriptionPlain *string `json:"description_plain"`
		User             string  `json:"user"`
		Organization     string  `json:"organization"`
		Secret           bool    `json:"secret"`
		CreatedAt        string  `json:"created_at"`
		UpdatedAt        string  `json:"updated_at"`
	}
	type seedInvitee struct {
		UUID                string              `json:"uuid"`
		ID                  string              `json:"id"`
		Event               string              `json:"event"`
		Name                string              `json:"name"`
		Email               string              `json:"email"`
		Status              string              `json:"status"`
		Timezone            string              `json:"timezone"`
		QuestionsAndAnswers []QuestionAndAnswer `json:"questions_and_answers"`
		Cancellation        *Cancellation       `json:"cancellation"`
		CreatedAt           string              `json:"created_at"`
		UpdatedAt           string              `json:"updated_at"`
	}
	type seedEvent struct {
		UUID             string            `json:"uuid"`
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		Status           string            `json:"status"`
		StartTime        string            `json:"start_time"`
		EndTime          string            `json:"end_time"`
		EventType        string            `json:"event_type"`
		User             string            `json:"user"`
		Organization     string            `json:"organization"`
		Location         *EventLocation    `json:"location"`
		EventMemberships []EventMembership `json:"event_memberships"`
		EventGuests      []EventGuest      `json:"event_guests"`
		Cancellation     *Cancellation     `json:"cancellation"`
		Invitees         []seedInvitee     `json:"invitees"`
		CreatedAt        string            `json:"created_at"`
		UpdatedAt        string            `json:"updated_at"`
	}
	type seedWebhook struct {
		UUID         string   `json:"uuid"`
		ID           string   `json:"id"`
		URL          string   `json:"url"`
		CallbackURL  string   `json:"callback_url"`
		Events       []string `json:"events"`
		Scope        string   `json:"scope"`
		Organization string   `json:"organization"`
		User         string   `json:"user"`
		Creator      string   `json:"creator"`
		SigningKey   string   `json:"signing_key"`
		State        string   `json:"state"`
	}

	var seed struct {
		Users                []seedUser      `json:"users"`
		EventTypes           []seedEventType `json:"event_types"`
		ScheduledEvents      []seedEvent     `json:"scheduled_events"`
		Invitees             []seedInvitee   `json:"invitees"`
		WebhookSubscriptions []seedWebhook   `json:"webhook_subscriptions"`
		Webhooks             []seedWebhook   `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode calendly seed: %w", err)
	}

	now := store.NowUTC()

	// 1. Users
	for _, su := range seed.Users {
		uid := firstNonEmpty(extractUUID(su.UUID), extractUUID(su.ID), store.NewUUIDv7())
		orgUUID := firstNonEmpty(extractUUID(su.CurrentOrganization), extractUUID(su.Organization), DefaultOrganizationUUID)
		slug := strings.TrimSpace(su.Slug)
		if slug == "" {
			slug = slugify(firstNonEmpty(su.Name, uid))
		}
		tz := firstNonEmpty(su.Timezone, "UTC")
		ct := firstNonEmpty(su.CreatedAt, now)
		ut := firstNonEmpty(su.UpdatedAt, ct)
		u := User{
			URI:                 t.userURI(uid),
			Name:                firstNonEmpty(su.Name, uid),
			Slug:                slug,
			Email:               su.Email,
			SchedulingURL:       fmt.Sprintf("%s/%s", t.webBase(), slug),
			Timezone:            tz,
			AvatarURL:           su.AvatarURL,
			CreatedAt:           ct,
			UpdatedAt:           ut,
			CurrentOrganization: t.orgURI(orgUUID),
			ResourceType:        "User",
		}
		if err := t.repo.Put(ctx, "user", uid, u); err != nil {
			return err
		}
	}

	// 2. Event types
	for _, se := range seed.EventTypes {
		etID := firstNonEmpty(extractUUID(se.UUID), extractUUID(se.ID), store.NewUUIDv7())
		userUUID := firstNonEmpty(extractUUID(se.User), DefaultUserUUID)
		owner := t.resolveUserLocked(ctx, userUUID)
		orgUUID := firstNonEmpty(extractUUID(se.Organization), extractUUID(owner.CurrentOrganization), DefaultOrganizationUUID)
		slug := strings.TrimSpace(se.Slug)
		if slug == "" {
			slug = slugify(firstNonEmpty(se.Name, etID))
		}
		active := true
		if se.Active != nil {
			active = *se.Active
		}
		dur := se.Duration
		if dur <= 0 {
			dur = 30
		}
		ct := firstNonEmpty(se.CreatedAt, now)
		ut := firstNonEmpty(se.UpdatedAt, ct)
		var descHTML *string
		if se.DescriptionPlain != nil {
			descHTML = strPtr("<p>" + *se.DescriptionPlain + "</p>")
		}
		et := EventType{
			URI:              t.eventTypeURI(etID),
			Name:             firstNonEmpty(se.Name, "Meeting"),
			Active:           active,
			BookingMethod:    "instant",
			Slug:             slug,
			SchedulingURL:    fmt.Sprintf("%s/%s/%s", t.webBase(), owner.Slug, slug),
			Duration:         dur,
			Kind:             firstNonEmpty(se.Kind, "solo"),
			Type:             firstNonEmpty(se.Type, "StandardEventType"),
			Color:            firstNonEmpty(se.Color, "#8247f5"),
			CreatedAt:        ct,
			UpdatedAt:        ut,
			DescriptionPlain: se.DescriptionPlain,
			DescriptionHTML:  descHTML,
			Profile: Profile{
				Type:  "User",
				Name:  owner.Name,
				Owner: owner.URI,
			},
			Secret:       se.Secret,
			Organization: t.orgURI(orgUUID),
		}
		if err := t.repo.Put(ctx, "event_type", etID, et); err != nil {
			return err
		}
	}

	putSeedInvitee := func(evUUID string, si seedInvitee) error {
		invID := firstNonEmpty(extractUUID(si.UUID), extractUUID(si.ID), store.NewUUIDv7())
		st := firstNonEmpty(strings.ToLower(strings.TrimSpace(si.Status)), "active")
		ct := firstNonEmpty(si.CreatedAt, now)
		ut := firstNonEmpty(si.UpdatedAt, ct)
		qas := si.QuestionsAndAnswers
		if qas == nil {
			qas = []QuestionAndAnswer{}
		}
		inv := Invitee{
			URI:                 t.inviteeURI(evUUID, invID),
			Email:               strings.TrimSpace(si.Email),
			Name:                firstNonEmpty(si.Name, strings.Split(si.Email, "@")[0]),
			Status:              st,
			Timezone:            firstNonEmpty(si.Timezone, "UTC"),
			Event:               t.scheduledEventURI(evUUID),
			CreatedAt:           ct,
			UpdatedAt:           ut,
			CancelURL:           fmt.Sprintf("%s/cancellations/%s", t.webBase(), invID),
			RescheduleURL:       fmt.Sprintf("%s/reschedulings/%s", t.webBase(), invID),
			QuestionsAndAnswers: qas,
			Cancellation:        si.Cancellation,
		}
		return t.repo.Put(ctx, "invitee", invID, inv)
	}

	// 3. Scheduled events (and nested invitees)
	for _, sev := range seed.ScheduledEvents {
		evID := firstNonEmpty(extractUUID(sev.UUID), extractUUID(sev.ID), store.NewUUIDv7())
		etUUID := firstNonEmpty(extractUUID(sev.EventType), DefaultEventTypeUUID)
		et, hasET := t.getEventTypeLocked(ctx, etUUID)
		hostUUID := firstNonEmpty(extractUUID(sev.User), extractUUID(et.Profile.Owner), DefaultUserUUID)
		host := t.resolveUserLocked(ctx, hostUUID)
		orgUUID := firstNonEmpty(extractUUID(sev.Organization), extractUUID(et.Organization), extractUUID(host.CurrentOrganization), DefaultOrganizationUUID)

		st := firstNonEmpty(strings.ToLower(strings.TrimSpace(sev.Status)), "active")
		startStr := strings.TrimSpace(sev.StartTime)
		if startStr == "" {
			startStr = time.Now().UTC().Truncate(time.Hour).Add(time.Hour).Format(time.RFC3339)
		}
		endStr := strings.TrimSpace(sev.EndTime)
		if endStr == "" {
			dur := 30
			if hasET && et.Duration > 0 {
				dur = et.Duration
			}
			if parsed, err := time.Parse(time.RFC3339, startStr); err == nil {
				endStr = parsed.Add(time.Duration(dur) * time.Minute).Format(time.RFC3339)
			} else {
				endStr = startStr
			}
		}

		memberships := sev.EventMemberships
		if len(memberships) == 0 {
			memberships = []EventMembership{
				{
					User:      host.URI,
					UserEmail: host.Email,
					UserName:  host.Name,
				},
			}
		} else {
			for i := range memberships {
				if memberships[i].User != "" && !strings.HasPrefix(memberships[i].User, "http") {
					u := t.resolveUserLocked(ctx, memberships[i].User)
					memberships[i].User = u.URI
					if memberships[i].UserEmail == "" {
						memberships[i].UserEmail = u.Email
					}
					if memberships[i].UserName == "" {
						memberships[i].UserName = u.Name
					}
				}
			}
		}

		guests := sev.EventGuests
		if guests == nil {
			guests = []EventGuest{}
		}
		ct := firstNonEmpty(sev.CreatedAt, now)
		ut := firstNonEmpty(sev.UpdatedAt, ct)

		activeCount := 0
		for _, inv := range sev.Invitees {
			invStatus := firstNonEmpty(strings.ToLower(strings.TrimSpace(inv.Status)), st)
			if invStatus == "active" {
				activeCount++
			}
		}
		totalCount := len(sev.Invitees)
		limit := totalCount
		if limit < 1 {
			limit = 1
		}

		evName := firstNonEmpty(sev.Name, et.Name, "30 Minute Meeting")
		ev := ScheduledEvent{
			URI:              t.scheduledEventURI(evID),
			Name:             evName,
			Status:           st,
			StartTime:        startStr,
			EndTime:          endStr,
			EventType:        t.eventTypeURI(etUUID),
			Location:         sev.Location,
			InviteesCounter:  InviteesCounter{Total: totalCount, Active: activeCount, Limit: limit},
			CreatedAt:        ct,
			UpdatedAt:        ut,
			EventMemberships: memberships,
			EventGuests:      guests,
			Cancellation:     sev.Cancellation,
			Organization:     t.orgURI(orgUUID),
		}
		if err := t.repo.Put(ctx, "scheduled_event", evID, ev); err != nil {
			return err
		}
		for _, inv := range sev.Invitees {
			if inv.Status == "" {
				inv.Status = st
			}
			if err := putSeedInvitee(evID, inv); err != nil {
				return err
			}
		}
	}

	// 4. Top-level invitees
	for _, si := range seed.Invitees {
		evUUID := extractUUID(si.Event)
		if evUUID == "" {
			continue
		}
		if err := putSeedInvitee(evUUID, si); err != nil {
			return err
		}
		// Sync event's invitees_counter if the event exists.
		var ev ScheduledEvent
		if err := t.repo.Get(ctx, "scheduled_event", evUUID, &ev); err == nil {
			ev.InviteesCounter.Total++
			if firstNonEmpty(strings.ToLower(strings.TrimSpace(si.Status)), "active") == "active" {
				ev.InviteesCounter.Active++
			}
			if ev.InviteesCounter.Limit < ev.InviteesCounter.Total {
				ev.InviteesCounter.Limit = ev.InviteesCounter.Total
			}
			_ = t.repo.Put(ctx, "scheduled_event", evUUID, ev)
		}
	}

	// 5. Webhook subscriptions (supports both webhook_subscriptions and webhooks keys)
	allHooks := append([]seedWebhook(nil), seed.WebhookSubscriptions...)
	allHooks = append(allHooks, seed.Webhooks...)
	for _, sh := range allHooks {
		cbURL := firstNonEmpty(sh.CallbackURL, sh.URL)
		if cbURL == "" {
			continue
		}
		whID := firstNonEmpty(extractUUID(sh.UUID), extractUUID(sh.ID), store.NewUUIDv7())
		scope := firstNonEmpty(strings.ToLower(strings.TrimSpace(sh.Scope)), "organization")
		orgUUID := firstNonEmpty(extractUUID(sh.Organization), DefaultOrganizationUUID)
		creatorUUID := firstNonEmpty(extractUUID(sh.Creator), extractUUID(sh.User), DefaultUserUUID)
		var userPtr *string
		if u := extractUUID(sh.User); u != "" {
			userPtr = strPtr(t.userURI(u))
		}
		events := sh.Events
		if len(events) == 0 {
			events = []string{"invitee.created", "invitee.canceled"}
		}
		signingKey := firstNonEmpty(sh.SigningKey, saasutil.RandomID("whsec_", 16))
		sub := WebhookSubscription{
			URI:          t.webhookURI(whID),
			CallbackURL:  cbURL,
			CreatedAt:    now,
			UpdatedAt:    now,
			State:        firstNonEmpty(sh.State, "active"),
			Events:       events,
			Scope:        scope,
			Organization: t.orgURI(orgUUID),
			User:         userPtr,
			Creator:      t.userURI(creatorUUID),
		}
		stored := storedWebhookSubscription{
			Subscription: sub,
			SigningKey:   signingKey,
		}
		if err := t.repo.Put(ctx, "webhook_subscription", whID, stored); err != nil {
			return err
		}
	}

	return nil
}

// -----------------------------------------------------------------------------
// HTTP Routing & Error / Envelope Helpers
// -----------------------------------------------------------------------------

func writeCalendlyError(w http.ResponseWriter, status int, title, message string, details ...ErrorDetail) {
	resp := ErrorResponse{
		Title:   title,
		Message: message,
		Details: details,
	}
	saasutil.WriteJSON(w, status, resp)
}

func writeUnauthenticated(w http.ResponseWriter) {
	writeCalendlyError(w, http.StatusUnauthorized, "Unauthenticated", "The access token is invalid")
}

func writeNotFound(w http.ResponseWriter) {
	writeCalendlyError(w, http.StatusNotFound, "Resource Not Found", "The server could not find the requested resource.")
}

func writeInvalidArgument(w http.ResponseWriter, message string, details ...ErrorDetail) {
	if message == "" {
		message = "The supplied parameters are invalid."
	}
	writeCalendlyError(w, http.StatusBadRequest, "Invalid Argument", message, details...)
}

func writeResource(w http.ResponseWriter, status int, res any) {
	saasutil.WriteJSON(w, status, map[string]any{
		"resource": res,
	})
}

func (t *Twin) writeCollection(w http.ResponseWriter, r *http.Request, totalItems int, sliceFn func(offset, limit int) any) {
	count := saasutil.IntQuery(r, "count", 20, 100)
	if count <= 0 {
		count = 20
	}
	offset := decodePageToken(r.URL.Query().Get("page_token"))
	if offset > totalItems {
		offset = totalItems
	}
	end := offset + count
	if end > totalItems {
		end = totalItems
	}
	hasNext := end < totalItems
	hasPrev := offset > 0

	var nextTok, nextPage, prevTok, prevPage *string
	if hasNext {
		tok := encodePageToken(end)
		nextTok = &tok
		q := r.URL.Query()
		q.Set("page_token", tok)
		q.Set("count", strconv.Itoa(count))
		u := fmt.Sprintf("%s%s?%s", t.apiBase(), r.URL.Path, q.Encode())
		nextPage = &u
	}
	if hasPrev {
		prevOffset := offset - count
		if prevOffset < 0 {
			prevOffset = 0
		}
		tok := encodePageToken(prevOffset)
		prevTok = &tok
		q := r.URL.Query()
		q.Set("page_token", tok)
		q.Set("count", strconv.Itoa(count))
		u := fmt.Sprintf("%s%s?%s", t.apiBase(), r.URL.Path, q.Encode())
		prevPage = &u
	}

	pageItems := sliceFn(offset, end-offset)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"collection": pageItems,
		"pagination": Pagination{
			Count:             end - offset,
			NextPage:          nextPage,
			PreviousPage:      prevPage,
			NextPageToken:     nextTok,
			PreviousPageToken: prevTok,
		},
	})
}

func encodePageToken(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodePageToken(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
		return n
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(string(b))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(r.Context(), tok, saasutil.AuthKindBearer, saasutil.AuthKindOAuthAccess)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":     "simverse-calendly",
				"status":      "ok",
				"api_version": "v2",
			})
			return
		}
		writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
		return
	}

	// OAuth 2.0 endpoints (auth.calendly.<tld> and calendly.<tld>)
	switch path {
	case "/oauth/token":
		t.handleOAuthToken(w, r)
		return
	case "/oauth/revoke":
		t.handleOAuthRevoke(w, r)
		return
	}

	// All Calendly API v2 endpoints require Bearer authentication.
	cred, ok := t.authenticate(r)
	if !ok {
		writeUnauthenticated(w)
		return
	}

	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch segs[0] {
	case "users":
		t.routeUsers(w, r, cred, segs[1:])
	case "event_types":
		t.routeEventTypes(w, r, cred, segs[1:])
	case "event_type_available_times":
		if len(segs) == 1 && r.Method == http.MethodGet {
			t.handleGetEventTypeAvailableTimes(w, r)
			return
		}
		writeNotFound(w)
	case "scheduled_events":
		t.routeScheduledEvents(w, r, cred, segs[1:])
	case "webhook_subscriptions":
		t.routeWebhookSubscriptions(w, r, cred, segs[1:])
	default:
		writeNotFound(w)
	}
}

// -----------------------------------------------------------------------------
// OAuth 2.0 Endpoints
// -----------------------------------------------------------------------------

func (t *Twin) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	t.auth.HandleOAuth2Token(w, r, saasutil.OAuthTokenOptions{
		TokenPrefix:   "cal_at_",
		RefreshPrefix: "cal_rt_",
		DefaultScope:  "default",
		ExpiresIn:     7200,
		AllowedGrants: []string{"authorization_code", "refresh_token", "client_credentials"},
		ExtraFields: func(_ map[string]any, _, _ string) map[string]any {
			return map[string]any{
				"created_at":   time.Now().UTC().Unix(),
				"owner":        t.userURI(DefaultUserUUID),
				"organization": t.orgURI(DefaultOrganizationUUID),
			}
		},
	})
}

func (t *Twin) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		saasutil.WriteJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"error":             "invalid_request",
			"error_description": "revoke endpoint requires POST",
		})
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "malformed revoke request body",
		})
		return
	}

	// If client credentials are supplied (body or Basic auth), verify them against AuthStore.
	clientID := saasutil.StringParam(params, "client_id")
	clientSecret := saasutil.StringParam(params, "client_secret")
	if basicUser, basicPass, ok := saasutil.ExtractBasic(r); ok {
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}
	if clientID != "" || clientSecret != "" {
		creds, err := t.auth.ListEffective(r.Context())
		if err != nil {
			saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
			return
		}
		validClient := false
		for _, c := range creds {
			if c.Kind == saasutil.AuthKindOAuthClient && !c.Revoked && !c.IsExpired() &&
				c.ClientID == clientID && (c.ClientSecret == "" || c.ClientSecret == clientSecret) {
				validClient = true
				break
			}
		}
		if !validClient {
			saasutil.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_client",
				"error_description": "invalid client credentials",
			})
			return
		}
	}

	tok := saasutil.StringParam(params, "token")
	if tok == "" {
		saasutil.WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_request",
			"error_description": "token is required",
		})
		return
	}

	t.mu.Lock()
	_, err = t.auth.RevokeByToken(r.Context(), tok)
	t.mu.Unlock()
	if err != nil {
		saasutil.WriteJSON(w, http.StatusInternalServerError, map[string]any{"error": "server_error"})
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{})
}

// -----------------------------------------------------------------------------
// Users Endpoints
// -----------------------------------------------------------------------------

func (t *Twin) routeUsers(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, rest []string) {
	if len(rest) != 1 {
		writeNotFound(w)
		return
	}
	if r.Method != http.MethodGet {
		writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if rest[0] == "me" {
		u := t.resolveAuthenticatedUserLocked(r.Context(), cred)
		writeResource(w, http.StatusOK, u)
		return
	}
	u, ok := t.getUserLocked(r.Context(), rest[0])
	if !ok {
		writeNotFound(w)
		return
	}
	writeResource(w, http.StatusOK, u)
}

func (t *Twin) resolveAuthenticatedUserLocked(ctx context.Context, cred saasutil.Credential) User {
	uid := firstNonEmpty(cred.Metadata["user_uuid"], cred.Owner, DefaultUserUUID)
	if u, ok := t.getUserLocked(ctx, uid); ok {
		return u
	}
	// If seeded credential references a custom owner not yet in users table, synthesize a consistent user view.
	orgUUID := firstNonEmpty(cred.Metadata["org_uuid"], cred.TenantID, DefaultOrganizationUUID)
	name := firstNonEmpty(cred.Metadata["user_name"], cred.Owner, DefaultUserName)
	email := firstNonEmpty(cred.Email, DefaultUserEmail)
	slug := slugify(name)
	return User{
		URI:                 t.userURI(uid),
		Name:                name,
		Slug:                slug,
		Email:               email,
		SchedulingURL:       fmt.Sprintf("%s/%s", t.webBase(), slug),
		Timezone:            "UTC",
		CreatedAt:           firstNonEmpty(cred.CreatedAt, "2026-01-01T00:00:00.000000Z"),
		UpdatedAt:           firstNonEmpty(cred.CreatedAt, "2026-01-01T00:00:00.000000Z"),
		CurrentOrganization: t.orgURI(orgUUID),
		ResourceType:        "User",
	}
}

func (t *Twin) resolveUserLocked(ctx context.Context, ref string) User {
	if u, ok := t.getUserLocked(ctx, ref); ok {
		return u
	}
	return t.defaultUser()
}

func (t *Twin) getUserLocked(ctx context.Context, ref string) (User, bool) {
	uid := extractUUID(ref)
	if uid == "" {
		return User{}, false
	}
	var u User
	if err := t.repo.Get(ctx, "user", uid, &u); err == nil {
		return u, true
	}
	if uid == DefaultUserUUID {
		return t.defaultUser(), true
	}
	return User{}, false
}

// -----------------------------------------------------------------------------
// Event Types & Available Times Endpoints
// -----------------------------------------------------------------------------

func (t *Twin) routeEventTypes(w http.ResponseWriter, r *http.Request, _ saasutil.Credential, rest []string) {
	if r.Method != http.MethodGet {
		writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if len(rest) == 0 {
		t.handleListEventTypesLocked(w, r)
		return
	}
	if len(rest) == 1 {
		et, ok := t.getEventTypeLocked(r.Context(), rest[0])
		if !ok {
			writeNotFound(w)
			return
		}
		writeResource(w, http.StatusOK, et)
		return
	}
	writeNotFound(w)
}

func (t *Twin) getEventTypeLocked(ctx context.Context, ref string) (EventType, bool) {
	etID := extractUUID(ref)
	if etID == "" {
		return EventType{}, false
	}
	var et EventType
	if err := t.repo.Get(ctx, "event_type", etID, &et); err == nil {
		return et, true
	}
	if etID == DefaultEventTypeUUID {
		return t.defaultEventType(), true
	}
	return EventType{}, false
}

func (t *Twin) listAllEventTypesLocked(ctx context.Context) ([]EventType, error) {
	recs, err := t.repo.List(ctx, "event_type")
	if err != nil {
		return nil, err
	}
	out := make([]EventType, 0, len(recs)+1)
	hasDefault := false
	for _, rec := range recs {
		var et EventType
		if err := json.Unmarshal(rec.Payload, &et); err == nil {
			if extractUUID(et.URI) == DefaultEventTypeUUID {
				hasDefault = true
			}
			out = append(out, et)
		}
	}
	if !hasDefault {
		out = append([]EventType{t.defaultEventType()}, out...)
	}
	return out, nil
}

func (t *Twin) handleListEventTypesLocked(w http.ResponseWriter, r *http.Request) {
	items, err := t.listAllEventTypesLocked(r.Context())
	if err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	q := r.URL.Query()
	userFilter := extractUUID(q.Get("user"))
	orgFilter := extractUUID(q.Get("organization"))
	activeRaw := strings.TrimSpace(q.Get("active"))
	var activeFilter *bool
	if activeRaw != "" {
		b, err := strconv.ParseBool(activeRaw)
		if err != nil {
			writeInvalidArgument(w, "Invalid active filter value.", ErrorDetail{
				Parameter: "active",
				Message:   "must be true or false",
			})
			return
		}
		activeFilter = &b
	}

	filtered := make([]EventType, 0, len(items))
	for _, et := range items {
		if userFilter != "" && extractUUID(et.Profile.Owner) != userFilter {
			continue
		}
		if orgFilter != "" && extractUUID(et.Organization) != orgFilter {
			continue
		}
		if activeFilter != nil && et.Active != *activeFilter {
			continue
		}
		filtered = append(filtered, et)
	}

	switch strings.ToLower(strings.TrimSpace(q.Get("sort"))) {
	case "name:desc":
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].Name > filtered[j].Name })
	case "name:asc":
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].Name < filtered[j].Name })
	case "created_at:desc":
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt > filtered[j].CreatedAt })
	default:
		sort.Slice(filtered, func(i, j int) bool {
			if filtered[i].CreatedAt != filtered[j].CreatedAt {
				return filtered[i].CreatedAt < filtered[j].CreatedAt
			}
			return filtered[i].URI < filtered[j].URI
		})
	}

	t.writeCollection(w, r, len(filtered), func(offset, limit int) any {
		page, _ := saasutil.PaginateSlice(filtered, offset, limit)
		return page
	})
}

func (t *Twin) handleGetEventTypeAvailableTimes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	etRef := strings.TrimSpace(q.Get("event_type"))
	startRaw := strings.TrimSpace(q.Get("start_time"))
	endRaw := strings.TrimSpace(q.Get("end_time"))

	var details []ErrorDetail
	if etRef == "" {
		details = append(details, ErrorDetail{Parameter: "event_type", Message: "is required"})
	}
	if startRaw == "" {
		details = append(details, ErrorDetail{Parameter: "start_time", Message: "is required"})
	}
	if endRaw == "" {
		details = append(details, ErrorDetail{Parameter: "end_time", Message: "is required"})
	}
	if len(details) > 0 {
		writeInvalidArgument(w, "The supplied parameters are invalid.", details...)
		return
	}

	startTime, err := time.Parse(time.RFC3339, startRaw)
	if err != nil {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "start_time",
			Message:   "must be a valid RFC3339 timestamp",
		})
		return
	}
	endTime, err := time.Parse(time.RFC3339, endRaw)
	if err != nil {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "end_time",
			Message:   "must be a valid RFC3339 timestamp",
		})
		return
	}
	startTime = startTime.UTC()
	endTime = endTime.UTC()

	if !endTime.After(startTime) {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "end_time",
			Message:   "must be after start_time",
		})
		return
	}
	if endTime.Sub(startTime) > 7*24*time.Hour {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "end_time",
			Message:   "time range cannot exceed 7 days",
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	et, ok := t.getEventTypeLocked(r.Context(), etRef)
	if !ok {
		writeNotFound(w)
		return
	}
	if !et.Active {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"collection": []AvailableTime{}})
		return
	}

	// Load active scheduled events for the event type's host to exclude busy intervals.
	events, err := t.listAllScheduledEventsLocked(r.Context())
	if err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	type interval struct {
		start time.Time
		end   time.Time
	}
	hostUUID := extractUUID(et.Profile.Owner)
	busy := make([]interval, 0)
	for _, ev := range events {
		if ev.Status != "active" {
			continue
		}
		if hostUUID != "" && !eventHasHost(ev, hostUUID) && extractUUID(ev.EventType) != extractUUID(et.URI) {
			continue
		}
		s, err1 := time.Parse(time.RFC3339, ev.StartTime)
		e, err2 := time.Parse(time.RFC3339, ev.EndTime)
		if err1 == nil && err2 == nil {
			busy = append(busy, interval{start: s.UTC(), end: e.UTC()})
		}
	}

	dur := time.Duration(et.Duration) * time.Minute
	if dur <= 0 {
		dur = 30 * time.Minute
	}

	isBusy := func(slotStart, slotEnd time.Time) bool {
		for _, b := range busy {
			if slotStart.Before(b.end) && slotEnd.After(b.start) {
				return true
			}
		}
		return false
	}

	const maxSlots = 100
	slots := make([]AvailableTime, 0)
	restrictBusinessHours := endTime.Sub(startTime) > 24*time.Hour

	collectSlots := func(weekdaysOnly bool) {
		for cur := startTime; !cur.Add(dur).After(endTime) && len(slots) < maxSlots; cur = cur.Add(dur) {
			if restrictBusinessHours {
				if weekdaysOnly && (cur.Weekday() == time.Saturday || cur.Weekday() == time.Sunday) {
					continue
				}
				if cur.Hour() < 9 || cur.Hour() >= 17 {
					continue
				}
			}
			slotEnd := cur.Add(dur)
			if isBusy(cur, slotEnd) {
				continue
			}
			ts := cur.Format(time.RFC3339)
			slots = append(slots, AvailableTime{
				Status:            "available",
				InviteesRemaining: 1,
				StartTime:         ts,
				SchedulingURL:     fmt.Sprintf("%s/%s", strings.TrimSuffix(et.SchedulingURL, "/"), ts),
			})
		}
	}

	collectSlots(true)
	if len(slots) == 0 && restrictBusinessHours {
		// Fallback for multi-day ranges that span only a weekend.
		collectSlots(false)
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"collection": slots,
	})
}

// -----------------------------------------------------------------------------
// Scheduled Events & Invitees Endpoints
// -----------------------------------------------------------------------------

func (t *Twin) routeScheduledEvents(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListScheduledEvents(w, r)
		case http.MethodPost:
			t.handleCreateScheduledEvent(w, r, cred)
		default:
			writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
		}
	case 1:
		if r.Method != http.MethodGet {
			writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
			return
		}
		t.handleGetScheduledEvent(w, r, rest[0])
	case 2:
		switch rest[1] {
		case "cancellation":
			if r.Method != http.MethodPost {
				writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
				return
			}
			t.handleCancelScheduledEvent(w, r, cred, rest[0])
		case "invitees":
			if r.Method != http.MethodGet {
				writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
				return
			}
			t.handleListEventInvitees(w, r, rest[0])
		default:
			writeNotFound(w)
		}
	case 3:
		if rest[1] == "invitees" && r.Method == http.MethodGet {
			t.handleGetEventInvitee(w, r, rest[0], rest[2])
			return
		}
		writeNotFound(w)
	default:
		writeNotFound(w)
	}
}

func (t *Twin) listAllScheduledEventsLocked(ctx context.Context) ([]ScheduledEvent, error) {
	recs, err := t.repo.List(ctx, "scheduled_event")
	if err != nil {
		return nil, err
	}
	out := make([]ScheduledEvent, 0, len(recs))
	for _, rec := range recs {
		var ev ScheduledEvent
		if err := json.Unmarshal(rec.Payload, &ev); err == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (t *Twin) listAllInviteesLocked(ctx context.Context) ([]Invitee, error) {
	recs, err := t.repo.List(ctx, "invitee")
	if err != nil {
		return nil, err
	}
	out := make([]Invitee, 0, len(recs))
	for _, rec := range recs {
		var inv Invitee
		if err := json.Unmarshal(rec.Payload, &inv); err == nil {
			out = append(out, inv)
		}
	}
	return out, nil
}

func (t *Twin) listInviteesForEventLocked(ctx context.Context, eventUUID string) ([]Invitee, error) {
	all, err := t.listAllInviteesLocked(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Invitee, 0)
	for _, inv := range all {
		if extractUUID(inv.Event) == eventUUID {
			out = append(out, inv)
		}
	}
	return out, nil
}

func (t *Twin) handleListScheduledEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	userFilter := extractUUID(q.Get("user"))
	orgFilter := extractUUID(q.Get("organization"))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if statusFilter != "" && statusFilter != "active" && statusFilter != "canceled" {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "status",
			Message:   "must be active or canceled",
		})
		return
	}
	emailFilter := strings.ToLower(strings.TrimSpace(q.Get("invitee_email")))

	var minStart, maxStart *time.Time
	if raw := strings.TrimSpace(q.Get("min_start_time")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
				Parameter: "min_start_time",
				Message:   "must be a valid RFC3339 timestamp",
			})
			return
		}
		u := parsed.UTC()
		minStart = &u
	}
	if raw := strings.TrimSpace(q.Get("max_start_time")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
				Parameter: "max_start_time",
				Message:   "must be a valid RFC3339 timestamp",
			})
			return
		}
		u := parsed.UTC()
		maxStart = &u
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	events, err := t.listAllScheduledEventsLocked(r.Context())
	if err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	var matchingEventIDs map[string]bool
	if emailFilter != "" {
		invitees, err := t.listAllInviteesLocked(r.Context())
		if err != nil {
			writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
			return
		}
		matchingEventIDs = make(map[string]bool)
		for _, inv := range invitees {
			if strings.ToLower(strings.TrimSpace(inv.Email)) == emailFilter {
				matchingEventIDs[extractUUID(inv.Event)] = true
			}
		}
	}

	filtered := make([]ScheduledEvent, 0, len(events))
	for _, ev := range events {
		if userFilter != "" && !eventHasHost(ev, userFilter) {
			continue
		}
		if orgFilter != "" && extractUUID(ev.Organization) != orgFilter {
			continue
		}
		if statusFilter != "" && strings.ToLower(ev.Status) != statusFilter {
			continue
		}
		if emailFilter != "" && !matchingEventIDs[extractUUID(ev.URI)] {
			continue
		}
		if minStart != nil || maxStart != nil {
			evStart, err := time.Parse(time.RFC3339, ev.StartTime)
			if err != nil {
				continue
			}
			evStart = evStart.UTC()
			if minStart != nil && evStart.Before(*minStart) {
				continue
			}
			if maxStart != nil && evStart.After(*maxStart) {
				continue
			}
		}
		filtered = append(filtered, ev)
	}

	switch strings.ToLower(strings.TrimSpace(q.Get("sort"))) {
	case "start_time:desc":
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].StartTime > filtered[j].StartTime })
	default:
		sort.Slice(filtered, func(i, j int) bool {
			if filtered[i].StartTime != filtered[j].StartTime {
				return filtered[i].StartTime < filtered[j].StartTime
			}
			return filtered[i].URI < filtered[j].URI
		})
	}

	t.writeCollection(w, r, len(filtered), func(offset, limit int) any {
		page, _ := saasutil.PaginateSlice(filtered, offset, limit)
		return page
	})
}

func (t *Twin) handleGetScheduledEvent(w http.ResponseWriter, r *http.Request, uuid string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var ev ScheduledEvent
	if err := t.repo.Get(r.Context(), "scheduled_event", extractUUID(uuid), &ev); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	writeResource(w, http.StatusOK, ev)
}

func (t *Twin) handleCreateScheduledEvent(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		Name        string         `json:"name"`
		EventType   string         `json:"event_type"`
		StartTime   string         `json:"start_time"`
		EndTime     string         `json:"end_time"`
		User        string         `json:"user"`
		Location    *EventLocation `json:"location"`
		InviteeName string         `json:"invitee_name"`
		InviteeEmail string        `json:"invitee_email"`
		Timezone    string         `json:"timezone"`
		QuestionsAndAnswers []QuestionAndAnswer `json:"questions_and_answers"`
		Invitee     *struct {
			Name                string              `json:"name"`
			Email               string              `json:"email"`
			Timezone            string              `json:"timezone"`
			QuestionsAndAnswers []QuestionAndAnswer `json:"questions_and_answers"`
		} `json:"invitee"`
		EventGuests []EventGuest `json:"event_guests"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeInvalidArgument(w, "Invalid JSON request body.")
		return
	}

	invEmail := strings.TrimSpace(req.InviteeEmail)
	invName := strings.TrimSpace(req.InviteeName)
	invTZ := strings.TrimSpace(req.Timezone)
	qas := req.QuestionsAndAnswers
	if req.Invitee != nil {
		if req.Invitee.Email != "" {
			invEmail = strings.TrimSpace(req.Invitee.Email)
		}
		if req.Invitee.Name != "" {
			invName = strings.TrimSpace(req.Invitee.Name)
		}
		if req.Invitee.Timezone != "" {
			invTZ = strings.TrimSpace(req.Invitee.Timezone)
		}
		if len(req.Invitee.QuestionsAndAnswers) > 0 {
			qas = req.Invitee.QuestionsAndAnswers
		}
	}
	if invEmail == "" {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "invitee_email",
			Message:   "is required",
		})
		return
	}
	if invName == "" {
		invName = strings.Split(invEmail, "@")[0]
	}
	if invTZ == "" {
		invTZ = "UTC"
	}
	if qas == nil {
		qas = []QuestionAndAnswer{}
	}

	t.mu.Lock()

	etUUID := extractUUID(req.EventType)
	var et EventType
	if etUUID != "" {
		var ok bool
		et, ok = t.getEventTypeLocked(r.Context(), etUUID)
		if !ok {
			t.mu.Unlock()
			writeNotFound(w)
			return
		}
	} else {
		et = t.defaultEventType()
		etUUID = DefaultEventTypeUUID
	}

	var startTime time.Time
	if strings.TrimSpace(req.StartTime) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.StartTime))
		if err != nil {
			t.mu.Unlock()
			writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
				Parameter: "start_time",
				Message:   "must be a valid RFC3339 timestamp",
			})
			return
		}
		startTime = parsed.UTC()
	} else {
		startTime = time.Now().UTC().Truncate(time.Hour).Add(time.Hour)
	}

	var endTime time.Time
	if strings.TrimSpace(req.EndTime) != "" {
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(req.EndTime))
		if err != nil {
			t.mu.Unlock()
			writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
				Parameter: "end_time",
				Message:   "must be a valid RFC3339 timestamp",
			})
			return
		}
		endTime = parsed.UTC()
		if !endTime.After(startTime) {
			t.mu.Unlock()
			writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
				Parameter: "end_time",
				Message:   "must be after start_time",
			})
			return
		}
	} else {
		dur := et.Duration
		if dur <= 0 {
			dur = 30
		}
		endTime = startTime.Add(time.Duration(dur) * time.Minute)
	}

	var host User
	if uRef := extractUUID(req.User); uRef != "" {
		host = t.resolveUserLocked(r.Context(), uRef)
	} else if ownerRef := extractUUID(et.Profile.Owner); ownerRef != "" {
		host = t.resolveUserLocked(r.Context(), ownerRef)
	} else {
		host = t.resolveAuthenticatedUserLocked(r.Context(), cred)
	}

	orgURI := firstNonEmpty(et.Organization, host.CurrentOrganization, t.orgURI(DefaultOrganizationUUID))
	now := store.NowUTC()
	evUUID := store.NewUUIDv7()
	invUUID := store.NewUUIDv7()

	guests := req.EventGuests
	if guests == nil {
		guests = []EventGuest{}
	}
	loc := req.Location
	if loc == nil {
		loc = &EventLocation{
			Type:     "zoom",
			Status:   "pushed",
			JoinURL:  fmt.Sprintf("https://zoom.%s/j/%s", t.tld, evUUID[:8]),
		}
	}

	ev := ScheduledEvent{
		URI:       t.scheduledEventURI(evUUID),
		Name:      firstNonEmpty(req.Name, et.Name, "30 Minute Meeting"),
		Status:    "active",
		StartTime: startTime.Format(time.RFC3339),
		EndTime:   endTime.Format(time.RFC3339),
		EventType: t.eventTypeURI(etUUID),
		Location:  loc,
		InviteesCounter: InviteesCounter{
			Total:  1,
			Active: 1,
			Limit:  1,
		},
		CreatedAt: now,
		UpdatedAt: now,
		EventMemberships: []EventMembership{
			{
				User:      host.URI,
				UserEmail: host.Email,
				UserName:  host.Name,
			},
		},
		EventGuests:  guests,
		Organization: orgURI,
	}

	inv := Invitee{
		URI:                 t.inviteeURI(evUUID, invUUID),
		Email:               invEmail,
		Name:                invName,
		Status:              "active",
		Timezone:            invTZ,
		Event:               ev.URI,
		CreatedAt:           now,
		UpdatedAt:           now,
		CancelURL:           fmt.Sprintf("%s/cancellations/%s", t.webBase(), invUUID),
		RescheduleURL:       fmt.Sprintf("%s/reschedulings/%s", t.webBase(), invUUID),
		QuestionsAndAnswers: qas,
	}

	if err := t.repo.Put(r.Context(), "scheduled_event", evUUID, ev); err != nil {
		t.mu.Unlock()
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if err := t.repo.Put(r.Context(), "invitee", invUUID, inv); err != nil {
		t.mu.Unlock()
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	hooks, _ := t.listMatchingWebhooksLocked(r.Context(), "invitee.created", ev)
	t.mu.Unlock()

	t.dispatchInviteeWebhook(hooks, "invitee.created", host.URI, ev, inv)

	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"resource": ev,
		"invitee":  inv,
	})
}

func (t *Twin) handleCancelScheduledEvent(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, eventUUID string) {
	var body struct {
		Reason string `json:"reason"`
	}
	// Body is optional for cancellation.
	if r.Body != nil {
		_ = saasutil.DecodeJSON(r, &body)
	}

	t.mu.Lock()

	evID := extractUUID(eventUUID)
	var ev ScheduledEvent
	if err := t.repo.Get(r.Context(), "scheduled_event", evID, &ev); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if ev.Status == "canceled" {
		t.mu.Unlock()
		writeCalendlyError(w, http.StatusForbidden, "Permission Denied", "This event has already been canceled.")
		return
	}

	actor := t.resolveAuthenticatedUserLocked(r.Context(), cred)
	now := store.NowUTC()
	cancellation := &Cancellation{
		CanceledBy:   actor.Name,
		Reason:       strings.TrimSpace(body.Reason),
		CancelerType: "host",
		CreatedAt:    now,
	}

	ev.Status = "canceled"
	ev.UpdatedAt = now
	ev.Cancellation = cancellation
	ev.InviteesCounter.Active = 0

	if err := t.repo.Put(r.Context(), "scheduled_event", evID, ev); err != nil {
		t.mu.Unlock()
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	invitees, _ := t.listInviteesForEventLocked(r.Context(), evID)
	canceledInvitees := make([]Invitee, 0, len(invitees))
	for _, inv := range invitees {
		invID := extractUUID(inv.URI)
		inv.Status = "canceled"
		inv.UpdatedAt = now
		inv.Cancellation = cancellation
		_ = t.repo.Put(r.Context(), "invitee", invID, inv)
		canceledInvitees = append(canceledInvitees, inv)
	}

	hooks, _ := t.listMatchingWebhooksLocked(r.Context(), "invitee.canceled", ev)
	t.mu.Unlock()

	if len(canceledInvitees) > 0 {
		for _, inv := range canceledInvitees {
			t.dispatchInviteeWebhook(hooks, "invitee.canceled", actor.URI, ev, inv)
		}
	} else {
		// Even if a seeded event had no explicit invitees, still emit a cancellation webhook payload.
		placeholder := Invitee{
			URI:          t.inviteeURI(evID, store.NewUUIDv7()),
			Status:       "canceled",
			Event:        ev.URI,
			CreatedAt:    ev.CreatedAt,
			UpdatedAt:    now,
			Cancellation: cancellation,
		}
		t.dispatchInviteeWebhook(hooks, "invitee.canceled", actor.URI, ev, placeholder)
	}

	writeResource(w, http.StatusCreated, cancellation)
}

func (t *Twin) handleListEventInvitees(w http.ResponseWriter, r *http.Request, eventUUID string) {
	q := r.URL.Query()
	emailFilter := strings.ToLower(strings.TrimSpace(q.Get("email")))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if statusFilter != "" && statusFilter != "active" && statusFilter != "canceled" {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "status",
			Message:   "must be active or canceled",
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	evID := extractUUID(eventUUID)
	var ev ScheduledEvent
	if err := t.repo.Get(r.Context(), "scheduled_event", evID, &ev); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	invitees, err := t.listInviteesForEventLocked(r.Context(), evID)
	if err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	filtered := make([]Invitee, 0, len(invitees))
	for _, inv := range invitees {
		if emailFilter != "" && strings.ToLower(strings.TrimSpace(inv.Email)) != emailFilter {
			continue
		}
		if statusFilter != "" && strings.ToLower(inv.Status) != statusFilter {
			continue
		}
		filtered = append(filtered, inv)
	}

	switch strings.ToLower(strings.TrimSpace(q.Get("sort"))) {
	case "created_at:desc":
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt > filtered[j].CreatedAt })
	default:
		sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	}

	t.writeCollection(w, r, len(filtered), func(offset, limit int) any {
		page, _ := saasutil.PaginateSlice(filtered, offset, limit)
		return page
	})
}

func (t *Twin) handleGetEventInvitee(w http.ResponseWriter, r *http.Request, eventUUID, inviteeUUID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	evID := extractUUID(eventUUID)
	invID := extractUUID(inviteeUUID)

	var ev ScheduledEvent
	if err := t.repo.Get(r.Context(), "scheduled_event", evID, &ev); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	var inv Invitee
	if err := t.repo.Get(r.Context(), "invitee", invID, &inv); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if extractUUID(inv.Event) != evID {
		writeNotFound(w)
		return
	}
	writeResource(w, http.StatusOK, inv)
}

// -----------------------------------------------------------------------------
// Webhook Subscriptions & Signed Delivery
// -----------------------------------------------------------------------------

func (t *Twin) routeWebhookSubscriptions(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, rest []string) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListWebhookSubscriptions(w, r)
		case http.MethodPost:
			t.handleCreateWebhookSubscription(w, r, cred)
		default:
			writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
		}
	case 1:
		switch r.Method {
		case http.MethodGet:
			t.handleGetWebhookSubscription(w, r, rest[0])
		case http.MethodDelete:
			t.handleDeleteWebhookSubscription(w, r, rest[0])
		default:
			writeCalendlyError(w, http.StatusMethodNotAllowed, "Method Not Allowed", "Method not allowed.")
		}
	default:
		writeNotFound(w)
	}
}

func (t *Twin) listAllWebhooksLocked(ctx context.Context) ([]storedWebhookSubscription, error) {
	recs, err := t.repo.List(ctx, "webhook_subscription")
	if err != nil {
		return nil, err
	}
	out := make([]storedWebhookSubscription, 0, len(recs))
	for _, rec := range recs {
		var sub storedWebhookSubscription
		if err := json.Unmarshal(rec.Payload, &sub); err == nil {
			out = append(out, sub)
		}
	}
	return out, nil
}

func (t *Twin) handleListWebhookSubscriptions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	orgFilter := extractUUID(q.Get("organization"))
	userFilter := extractUUID(q.Get("user"))
	scopeFilter := strings.ToLower(strings.TrimSpace(q.Get("scope")))
	if scopeFilter != "" && scopeFilter != "organization" && scopeFilter != "user" {
		writeInvalidArgument(w, "The supplied parameters are invalid.", ErrorDetail{
			Parameter: "scope",
			Message:   "must be organization or user",
		})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	all, err := t.listAllWebhooksLocked(r.Context())
	if err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	filtered := make([]WebhookSubscription, 0, len(all))
	for _, item := range all {
		sub := item.Subscription
		if orgFilter != "" && extractUUID(sub.Organization) != orgFilter {
			continue
		}
		if scopeFilter != "" && strings.ToLower(sub.Scope) != scopeFilter {
			continue
		}
		if userFilter != "" {
			if sub.User == nil || extractUUID(*sub.User) != userFilter {
				continue
			}
		}
		filtered = append(filtered, sub)
	}

	t.writeCollection(w, r, len(filtered), func(offset, limit int) any {
		page, _ := saasutil.PaginateSlice(filtered, offset, limit)
		return page
	})
}

func (t *Twin) handleCreateWebhookSubscription(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req struct {
		URL          string   `json:"url"`
		Events       []string `json:"events"`
		Organization string   `json:"organization"`
		User         string   `json:"user"`
		Scope        string   `json:"scope"`
		SigningKey   string   `json:"signing_key"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeInvalidArgument(w, "Invalid JSON request body.")
		return
	}

	var details []ErrorDetail
	cbURL := strings.TrimSpace(req.URL)
	if cbURL == "" {
		details = append(details, ErrorDetail{Parameter: "url", Message: "is required"})
	} else if parsed, err := url.Parse(cbURL); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		details = append(details, ErrorDetail{Parameter: "url", Message: "must be a valid http or https URL"})
	}

	if len(req.Events) == 0 {
		details = append(details, ErrorDetail{Parameter: "events", Message: "must contain at least one event"})
	} else {
		for _, ev := range req.Events {
			if !allowedWebhookEvents[ev] {
				details = append(details, ErrorDetail{Parameter: "events", Message: "unsupported event: " + ev})
			}
		}
	}

	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		if strings.TrimSpace(req.User) != "" {
			scope = "user"
		} else {
			scope = "organization"
		}
	}
	if scope != "organization" && scope != "user" {
		details = append(details, ErrorDetail{Parameter: "scope", Message: "must be organization or user"})
	}
	if scope == "user" && strings.TrimSpace(req.User) == "" {
		details = append(details, ErrorDetail{Parameter: "user", Message: "is required when scope is user"})
	}
	if len(details) > 0 {
		writeInvalidArgument(w, "The supplied parameters are invalid.", details...)
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	actor := t.resolveAuthenticatedUserLocked(r.Context(), cred)
	orgUUID := firstNonEmpty(extractUUID(req.Organization), extractUUID(actor.CurrentOrganization), DefaultOrganizationUUID)

	var userPtr *string
	if u := extractUUID(req.User); u != "" {
		userPtr = strPtr(t.userURI(u))
	}

	now := store.NowUTC()
	whUUID := store.NewUUIDv7()
	signingKey := strings.TrimSpace(req.SigningKey)
	if signingKey == "" {
		signingKey = saasutil.RandomID("whsec_", 16)
	}

	sub := WebhookSubscription{
		URI:          t.webhookURI(whUUID),
		CallbackURL:  cbURL,
		CreatedAt:    now,
		UpdatedAt:    now,
		State:        "active",
		Events:       append([]string(nil), req.Events...),
		Scope:        scope,
		Organization: t.orgURI(orgUUID),
		User:         userPtr,
		Creator:      actor.URI,
	}

	stored := storedWebhookSubscription{
		Subscription: sub,
		SigningKey:   signingKey,
	}
	if err := t.repo.Put(r.Context(), "webhook_subscription", whUUID, stored); err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}

	// Include signing_key in the creation response so clients can verify deliveries.
	respSub := sub
	respSub.SigningKey = signingKey
	writeResource(w, http.StatusCreated, respSub)
}

func (t *Twin) handleGetWebhookSubscription(w http.ResponseWriter, r *http.Request, uuid string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var stored storedWebhookSubscription
	if err := t.repo.Get(r.Context(), "webhook_subscription", extractUUID(uuid), &stored); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeNotFound(w)
			return
		}
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	writeResource(w, http.StatusOK, stored.Subscription)
}

func (t *Twin) handleDeleteWebhookSubscription(w http.ResponseWriter, r *http.Request, uuid string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), "webhook_subscription", extractUUID(uuid))
	if err != nil {
		writeCalendlyError(w, http.StatusInternalServerError, "Internal Server Error", err.Error())
		return
	}
	if !deleted {
		writeNotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) listMatchingWebhooksLocked(ctx context.Context, eventName string, ev ScheduledEvent) ([]storedWebhookSubscription, error) {
	all, err := t.listAllWebhooksLocked(ctx)
	if err != nil {
		return nil, err
	}
	evOrgUUID := extractUUID(ev.Organization)
	matched := make([]storedWebhookSubscription, 0)
	for _, item := range all {
		sub := item.Subscription
		if strings.ToLower(sub.State) != "active" {
			continue
		}
		if !containsString(sub.Events, eventName) {
			continue
		}
		if sub.Scope == "user" && sub.User != nil {
			if !eventHasHost(ev, extractUUID(*sub.User)) {
				continue
			}
		} else if sub.Organization != "" && evOrgUUID != "" && extractUUID(sub.Organization) != evOrgUUID {
			continue
		}
		matched = append(matched, item)
	}
	return matched, nil
}

// SignWebhookPayload computes the Calendly-Webhook-Signature header value
// ("t=<unix_ts>,v1=<hmac_sha256_hex>") over "<ts>.<raw_payload>" per official Calendly docs.
func SignWebhookPayload(signingKey string, ts int64, payload []byte) string {
	signedContent := make([]byte, 0, len(payload)+32)
	signedContent = append(signedContent, strconv.FormatInt(ts, 10)...)
	signedContent = append(signedContent, '.')
	signedContent = append(signedContent, payload...)
	sig := saasutil.HMACSHA256Hex(signingKey, signedContent)
	return fmt.Sprintf("t=%d,v1=%s", ts, sig)
}

func (t *Twin) dispatchInviteeWebhook(hooks []storedWebhookSubscription, eventName, createdByURI string, ev ScheduledEvent, inv Invitee) {
	if len(hooks) == 0 {
		return
	}
	envelope := map[string]any{
		"created_at": store.NowUTC(),
		"created_by": createdByURI,
		"event":      eventName,
		"payload": InviteeWebhookPayload{
			Invitee:        inv,
			ScheduledEvent: ev,
		},
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	ts := time.Now().UTC().Unix()
	for _, h := range hooks {
		headers := map[string]string{
			"Calendly-Webhook-Signature": SignWebhookPayload(h.SigningKey, ts, body),
		}
		t.webhooks.DispatchAsync(extractUUID(h.Subscription.URI), eventName, h.Subscription.CallbackURL, body, headers)
	}
}

// -----------------------------------------------------------------------------
// Small Helpers
// -----------------------------------------------------------------------------

func eventHasHost(ev ScheduledEvent, userUUID string) bool {
	for _, m := range ev.EventMemberships {
		if extractUUID(m.User) == userUUID {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "meeting"
	}
	return out
}
