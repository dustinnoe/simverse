package google_workspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	kindCalendar = "cal_calendar"
	kindCalEvent = "cal_event"
)

// Calendar represents a Google Calendar resource.
type Calendar struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Summary     string `json:"summary"`
	Description string `json:"description,omitempty"`
	TimeZone    string `json:"timeZone"`
	Primary     bool   `json:"primary,omitempty"`
	AccessRole  string `json:"accessRole,omitempty"`
	Selected    bool   `json:"selected,omitempty"`
}

// EventDateTime represents the start or end timestamp of a calendar event.
type EventDateTime struct {
	Date     string `json:"date,omitempty"`
	DateTime string `json:"dateTime,omitempty"`
	TimeZone string `json:"timeZone,omitempty"`
}

// EventPerson represents an event creator or organizer.
type EventPerson struct {
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Self        bool   `json:"self,omitempty"`
}

// EventAttendee represents an event attendee and their RSVP status.
type EventAttendee struct {
	Email          string `json:"email"`
	DisplayName    string `json:"displayName,omitempty"`
	Organizer      bool   `json:"organizer,omitempty"`
	Self           bool   `json:"self,omitempty"`
	Optional       bool   `json:"optional,omitempty"`
	ResponseStatus string `json:"responseStatus,omitempty"`
}

// CalendarEvent represents a Google Calendar event resource.
type CalendarEvent struct {
	Kind        string          `json:"kind"`
	ID          string          `json:"id"`
	CalendarID  string          `json:"-"`
	Status      string          `json:"status"`
	Summary     string          `json:"summary"`
	Description string          `json:"description,omitempty"`
	Location    string          `json:"location,omitempty"`
	Creator     *EventPerson    `json:"creator,omitempty"`
	Organizer   *EventPerson    `json:"organizer,omitempty"`
	Start       EventDateTime   `json:"start"`
	End         EventDateTime   `json:"end"`
	Attendees   []EventAttendee `json:"attendees,omitempty"`
	Recurrence  []string        `json:"recurrence,omitempty"`
	HTMLLink    string          `json:"htmlLink,omitempty"`
	Created     string          `json:"created,omitempty"`
	Updated     string          `json:"updated,omitempty"`
}

func defaultPrimaryCalendar() Calendar {
	return Calendar{
		Kind:       "calendar#calendarListEntry",
		ID:         "primary",
		Summary:    "Primary Calendar",
		TimeZone:   "UTC",
		Primary:    true,
		AccessRole: "owner",
		Selected:   true,
	}
}

func (t *Twin) handleCalendar(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	cred, ok := t.authenticate(w, r, allowAPIKey)
	if !ok {
		return
	}

	const prefix = "/calendar/v3"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Calendar endpoint not found.", "NOT_FOUND")
		return
	}
	sub := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")

	switch {
	case sub == "/users/me/calendarList":
		if r.Method != http.MethodGet {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.calListCalendars(w, r, true)
	case sub == "/calendars":
		switch r.Method {
		case http.MethodGet:
			t.calListCalendars(w, r, false)
		case http.MethodPost:
			t.calCreateCalendar(w, r)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case sub == "/freeBusy":
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.calFreeBusy(w, r)
	case strings.HasPrefix(sub, "/calendars/"):
		rest := strings.TrimPrefix(sub, "/calendars/")
		parts := strings.Split(rest, "/")
		calID := unescapeSegment(parts[0])
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				t.calGetCalendar(w, r, calID)
			case http.MethodDelete:
				t.calDeleteCalendar(w, r, calID)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
		if parts[1] == "events" {
			if len(parts) == 2 {
				switch r.Method {
				case http.MethodGet:
					t.calListEvents(w, r, calID)
				case http.MethodPost:
					t.calCreateEvent(w, r, calID, cred)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
			if len(parts) == 3 {
				eventID := unescapeSegment(parts[2])
				switch r.Method {
				case http.MethodGet:
					t.calGetEvent(w, r, calID, eventID)
				case http.MethodPatch:
					t.calUpdateEvent(w, r, calID, eventID, false)
				case http.MethodPut:
					t.calUpdateEvent(w, r, calID, eventID, true)
				case http.MethodDelete:
					t.calDeleteEvent(w, r, calID, eventID)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
		}
		writeGoogleError(w, http.StatusNotFound, "Calendar endpoint not found.", "NOT_FOUND")
	default:
		writeGoogleError(w, http.StatusNotFound, "Calendar endpoint not found.", "NOT_FOUND")
	}
}

func (t *Twin) loadCalendars(ctx context.Context) ([]Calendar, error) {
	recs, err := t.repo.List(ctx, kindCalendar)
	if err != nil {
		return nil, err
	}
	hasPrimary := false
	out := make([]Calendar, 0, len(recs)+1)
	for _, rec := range recs {
		var c Calendar
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			if c.ID == "primary" {
				hasPrimary = true
			}
			out = append(out, c)
		}
	}
	if !hasPrimary {
		out = append([]Calendar{defaultPrimaryCalendar()}, out...)
	}
	return out, nil
}

func (t *Twin) findCalendar(ctx context.Context, calID string) (Calendar, bool, error) {
	cals, err := t.loadCalendars(ctx)
	if err != nil {
		return Calendar{}, false, err
	}
	for _, c := range cals {
		if c.ID == calID {
			return c, true, nil
		}
	}
	return Calendar{}, false, nil
}

func (t *Twin) calListCalendars(w http.ResponseWriter, r *http.Request, asList bool) {
	cals, err := t.loadCalendars(r.Context())
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	for i := range cals {
		if asList {
			cals[i].Kind = "calendar#calendarListEntry"
		} else {
			cals[i].Kind = "calendar#calendar"
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":  "calendar#calendarList",
		"items": cals,
	})
}

func (t *Twin) calCreateCalendar(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID          string `json:"id"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		TimeZone    string `json:"timeZone"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		writeGoogleError(w, http.StatusBadRequest, "Calendar summary is required.", "INVALID_ARGUMENT")
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = saasutil.RandomID("cal_", 8) + "@group.calendar." + t.tld
	}
	tz := strings.TrimSpace(req.TimeZone)
	if tz == "" {
		tz = "UTC"
	}
	cal := Calendar{
		Kind:        "calendar#calendar",
		ID:          id,
		Summary:     summary,
		Description: req.Description,
		TimeZone:    tz,
		AccessRole:  "owner",
		Selected:    true,
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindCalendar, cal.ID, cal)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, cal)
}

func (t *Twin) calGetCalendar(w http.ResponseWriter, r *http.Request, calID string) {
	cal, ok, err := t.findCalendar(r.Context(), calID)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Calendar not found.", "NOT_FOUND")
		return
	}
	cal.Kind = "calendar#calendar"
	saasutil.WriteJSON(w, http.StatusOK, cal)
}

func (t *Twin) calDeleteCalendar(w http.ResponseWriter, r *http.Request, calID string) {
	if calID == "primary" {
		writeGoogleError(w, http.StatusBadRequest, "Cannot delete primary calendar.", "INVALID_ARGUMENT")
		return
	}
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindCalendar, calID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Calendar not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func eventRecordKey(calID, eventID string) string {
	return calID + "/" + eventID
}

func parseEventTime(dt EventDateTime) (time.Time, bool) {
	if dt.DateTime != "" {
		if parsed, err := time.Parse(time.RFC3339, dt.DateTime); err == nil {
			return parsed.UTC(), true
		}
		if parsed, err := time.Parse(time.RFC3339Nano, dt.DateTime); err == nil {
			return parsed.UTC(), true
		}
	}
	if dt.Date != "" {
		if parsed, err := time.Parse("2006-01-02", dt.Date); err == nil {
			return parsed.UTC(), true
		}
	}
	return time.Time{}, false
}

func (t *Twin) loadCalendarEvents(ctx context.Context, calID string) ([]CalendarEvent, error) {
	recs, err := t.repo.List(ctx, kindCalEvent)
	if err != nil {
		return nil, err
	}
	prefix := calID + "/"
	out := make([]CalendarEvent, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var ev CalendarEvent
		if err := json.Unmarshal(rec.Payload, &ev); err == nil {
			ev.CalendarID = calID
			out = append(out, ev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ti, _ := parseEventTime(out[i].Start)
		tj, _ := parseEventTime(out[j].Start)
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (t *Twin) calListEvents(w http.ResponseWriter, r *http.Request, calID string) {
	cal, ok, err := t.findCalendar(r.Context(), calID)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !ok {
		writeGoogleError(w, http.StatusNotFound, "Calendar not found.", "NOT_FOUND")
		return
	}

	events, err := t.loadCalendarEvents(r.Context(), calID)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	var timeMin, timeMax time.Time
	var hasMin, hasMax bool
	if raw := strings.TrimSpace(r.URL.Query().Get("timeMin")); raw != "" {
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			timeMin = parsed.UTC()
			hasMin = true
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("timeMax")); raw != "" {
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			timeMax = parsed.UTC()
			hasMax = true
		}
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	showDeleted := strings.EqualFold(r.URL.Query().Get("showDeleted"), "true")

	filtered := make([]CalendarEvent, 0, len(events))
	for _, ev := range events {
		if !showDeleted && strings.EqualFold(ev.Status, "cancelled") {
			continue
		}
		evStart, hasStart := parseEventTime(ev.Start)
		evEnd, hasEnd := parseEventTime(ev.End)
		if !hasEnd && hasStart {
			evEnd = evStart
			hasEnd = true
		}
		if hasMin && hasEnd && !evEnd.After(timeMin) && !evEnd.Equal(timeMin) {
			continue
		}
		if hasMax && hasStart && !evStart.Before(timeMax) {
			continue
		}
		if q != "" {
			matched := strings.Contains(strings.ToLower(ev.Summary), q) ||
				strings.Contains(strings.ToLower(ev.Description), q) ||
				strings.Contains(strings.ToLower(ev.Location), q)
			if !matched {
				for _, att := range ev.Attendees {
					if strings.Contains(strings.ToLower(att.Email), q) ||
						strings.Contains(strings.ToLower(att.DisplayName), q) {
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, ev)
	}

	maxResults := saasutil.IntQuery(r, "maxResults", 250, 2500)
	if len(filtered) > maxResults {
		filtered = filtered[:maxResults]
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":     "calendar#events",
		"summary":  cal.Summary,
		"timeZone": cal.TimeZone,
		"items":    filtered,
	})
}

func normalizeAttendees(atts []EventAttendee) []EventAttendee {
	for i := range atts {
		if strings.TrimSpace(atts[i].ResponseStatus) == "" {
			atts[i].ResponseStatus = "needsAction"
		}
	}
	return atts
}

func (t *Twin) calCreateEvent(w http.ResponseWriter, r *http.Request, calID string, cred saasutil.Credential) {
	if _, ok, err := t.findCalendar(r.Context(), calID); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	} else if !ok {
		writeGoogleError(w, http.StatusNotFound, "Calendar not found.", "NOT_FOUND")
		return
	}

	var ev CalendarEvent
	if err := saasutil.DecodeJSON(r, &ev); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = saasutil.RandomID("evt_", 8)
	}
	ev.Kind = "calendar#event"
	ev.CalendarID = calID
	if ev.Status == "" {
		ev.Status = "confirmed"
	}
	now := store.NowUTC()
	ev.Created = now
	ev.Updated = now
	ev.Attendees = normalizeAttendees(ev.Attendees)
	if ev.Creator == nil {
		email := cred.Email
		if email == "" {
			email = "admin@simverse.local"
		}
		ev.Creator = &EventPerson{Email: email, Self: true}
	}
	if ev.Organizer == nil {
		ev.Organizer = ev.Creator
	}
	ev.HTMLLink = fmt.Sprintf("https://calendar.googleapis.%s/calendar/event?eid=%s", t.tld, ev.ID)

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindCalEvent, eventRecordKey(calID, ev.ID), ev)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ev)
}

func (t *Twin) calGetEvent(w http.ResponseWriter, r *http.Request, calID, eventID string) {
	var ev CalendarEvent
	if err := t.repo.Get(r.Context(), kindCalEvent, eventRecordKey(calID, eventID), &ev); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Event not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ev)
}

func (t *Twin) calUpdateEvent(w http.ResponseWriter, r *http.Request, calID, eventID string, replace bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	key := eventRecordKey(calID, eventID)
	var existing CalendarEvent
	if err := t.repo.Get(r.Context(), kindCalEvent, key, &existing); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Event not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	if replace {
		var incoming CalendarEvent
		if err := saasutil.DecodeJSON(r, &incoming); err != nil {
			writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
			return
		}
		incoming.Kind = "calendar#event"
		incoming.ID = existing.ID
		incoming.CalendarID = calID
		incoming.Created = existing.Created
		incoming.Updated = store.NowUTC()
		if incoming.Status == "" {
			incoming.Status = "confirmed"
		}
		if incoming.Creator == nil {
			incoming.Creator = existing.Creator
		}
		if incoming.Organizer == nil {
			incoming.Organizer = existing.Organizer
		}
		incoming.HTMLLink = existing.HTMLLink
		incoming.Attendees = normalizeAttendees(incoming.Attendees)
		existing = incoming
	} else {
		var patch map[string]json.RawMessage
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
			return
		}
		if v, ok := patch["summary"]; ok {
			_ = json.Unmarshal(v, &existing.Summary)
		}
		if v, ok := patch["description"]; ok {
			_ = json.Unmarshal(v, &existing.Description)
		}
		if v, ok := patch["location"]; ok {
			_ = json.Unmarshal(v, &existing.Location)
		}
		if v, ok := patch["status"]; ok {
			_ = json.Unmarshal(v, &existing.Status)
		}
		if v, ok := patch["start"]; ok {
			_ = json.Unmarshal(v, &existing.Start)
		}
		if v, ok := patch["end"]; ok {
			_ = json.Unmarshal(v, &existing.End)
		}
		if v, ok := patch["attendees"]; ok {
			var atts []EventAttendee
			if err := json.Unmarshal(v, &atts); err == nil {
				existing.Attendees = normalizeAttendees(atts)
			}
		}
		if v, ok := patch["recurrence"]; ok {
			_ = json.Unmarshal(v, &existing.Recurrence)
		}
		existing.Updated = store.NowUTC()
	}

	if err := t.repo.Put(r.Context(), kindCalEvent, key, existing); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, existing)
}

func (t *Twin) calDeleteEvent(w http.ResponseWriter, r *http.Request, calID, eventID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindCalEvent, eventRecordKey(calID, eventID))
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Event not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) calFreeBusy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TimeMin  string `json:"timeMin"`
		TimeMax  string `json:"timeMax"`
		TimeZone string `json:"timeZone"`
		Items    []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	tMin, err1 := time.Parse(time.RFC3339, strings.TrimSpace(req.TimeMin))
	tMax, err2 := time.Parse(time.RFC3339, strings.TrimSpace(req.TimeMax))
	if err1 != nil || err2 != nil {
		writeGoogleError(w, http.StatusBadRequest, "Valid RFC3339 timeMin and timeMax are required.", "INVALID_ARGUMENT")
		return
	}

	calsResp := make(map[string]any, len(req.Items))
	for _, item := range req.Items {
		calID := item.ID
		_, exists, _ := t.findCalendar(r.Context(), calID)
		if !exists {
			calsResp[calID] = map[string]any{
				"errors": []map[string]string{{"domain": "global", "reason": "notFound"}},
				"busy":   []any{},
			}
			continue
		}
		events, _ := t.loadCalendarEvents(r.Context(), calID)
		busy := make([]map[string]string, 0)
		for _, ev := range events {
			if strings.EqualFold(ev.Status, "cancelled") {
				continue
			}
			evStart, okS := parseEventTime(ev.Start)
			evEnd, okE := parseEventTime(ev.End)
			if !okS || !okE {
				continue
			}
			if evEnd.After(tMin) && evStart.Before(tMax) {
				bStart := evStart
				if bStart.Before(tMin) {
					bStart = tMin
				}
				bEnd := evEnd
				if bEnd.After(tMax) {
					bEnd = tMax
				}
				busy = append(busy, map[string]string{
					"start": bStart.UTC().Format(time.RFC3339),
					"end":   bEnd.UTC().Format(time.RFC3339),
				})
			}
		}
		calsResp[calID] = map[string]any{"busy": busy}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":      "calendar#freeBusy",
		"timeMin":   tMin.UTC().Format(time.RFC3339),
		"timeMax":   tMax.UTC().Format(time.RFC3339),
		"calendars": calsResp,
	})
}

func (t *Twin) seedCalendar(ctx context.Context, data map[string]any) error {
	sources := []map[string]any{data}
	if nested, ok := data["calendar"].(map[string]any); ok {
		sources = append(sources, nested)
	}
	for _, src := range sources {
		cals, err := decodeSeedList[Calendar](src, "calendars")
		if err != nil {
			return fmt.Errorf("decode calendars: %w", err)
		}
		for _, c := range cals {
			if c.ID == "" {
				c.ID = saasutil.RandomID("cal_", 8) + "@group.calendar." + t.tld
			}
			if c.Kind == "" {
				c.Kind = "calendar#calendarListEntry"
			}
			if c.TimeZone == "" {
				c.TimeZone = "UTC"
			}
			if c.AccessRole == "" {
				c.AccessRole = "owner"
			}
			if err := t.repo.Put(ctx, kindCalendar, c.ID, c); err != nil {
				return err
			}
		}

		events, err := decodeSeedList[struct {
			CalendarID  string          `json:"calendar_id"`
			CalIDAlt    string          `json:"calendarId"`
			ID          string          `json:"id"`
			Status      string          `json:"status"`
			Summary     string          `json:"summary"`
			Description string          `json:"description"`
			Location    string          `json:"location"`
			Start       EventDateTime   `json:"start"`
			End         EventDateTime   `json:"end"`
			Attendees   []EventAttendee `json:"attendees"`
		}](src, "events", "calendar_events")
		if err != nil {
			return fmt.Errorf("decode events: %w", err)
		}
		for _, in := range events {
			calID := in.CalendarID
			if calID == "" {
				calID = in.CalIDAlt
			}
			if calID == "" {
				calID = "primary"
			}
			id := in.ID
			if id == "" {
				id = saasutil.RandomID("evt_", 8)
			}
			status := in.Status
			if status == "" {
				status = "confirmed"
			}
			now := store.NowUTC()
			ev := CalendarEvent{
				Kind:        "calendar#event",
				ID:          id,
				CalendarID:  calID,
				Status:      status,
				Summary:     in.Summary,
				Description: in.Description,
				Location:    in.Location,
				Start:       in.Start,
				End:         in.End,
				Attendees:   normalizeAttendees(in.Attendees),
				Created:     now,
				Updated:     now,
			}
			if err := t.repo.Put(ctx, kindCalEvent, eventRecordKey(calID, id), ev); err != nil {
				return err
			}
		}
	}
	return nil
}
