package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

// Channel represents a simulated Slack channel.
type Channel struct {
	ID         string `json:"id" yaml:"id"`
	Name       string `json:"name" yaml:"name"`
	Topic      string `json:"topic,omitempty" yaml:"topic,omitempty"`
	IsPrivate  bool   `json:"is_private" yaml:"is_private"`
	IsArchived bool   `json:"is_archived" yaml:"is_archived"`
	CreatedAt  string `json:"created_at" yaml:"created_at"`
}

// Message represents a message posted in a Slack channel.
type Message struct {
	TS        string `json:"ts" yaml:"ts"`
	Channel   string `json:"channel" yaml:"channel"`
	User      string `json:"user" yaml:"user"`
	Text      string `json:"text" yaml:"text"`
	ThreadTS  string `json:"thread_ts,omitempty" yaml:"thread_ts,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

// User represents a simulated Slack workspace member.
type User struct {
	ID             string `json:"id" yaml:"id"`
	Name           string `json:"name" yaml:"name"`
	RealName       string `json:"real_name,omitempty" yaml:"real_name,omitempty"`
	Email          string `json:"email,omitempty" yaml:"email,omitempty"`
	Deleted        bool   `json:"deleted" yaml:"deleted"`
	SessionRevoked bool   `json:"session_revoked" yaml:"session_revoked"`
}

// Event records an emitted Slack Events API payload.
type Event struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Channel   string         `json:"channel,omitempty"`
	User      string         `json:"user,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt string         `json:"created_at"`
}

// Twin implements the Slack SaaS twin (slack.<tld>).
type Twin struct {
	tld  string
	repo *store.RecordRepository
	mu   sync.Mutex
	seq  int64
}

// New creates a Slack SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	return &Twin{
		tld:  tld,
		repo: st.NewRepository("slack"),
	}
}

func (t *Twin) Name() string { return "slack" }

func (t *Twin) Hostnames() []string {
	return []string{
		"slack." + t.tld,
		"api.slack." + t.tld,
	}
}

func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var seed struct {
		Channels []Channel `json:"channels"`
		Users    []User    `json:"users"`
		Messages []Message `json:"messages"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode slack seed: %w", err)
	}

	now := store.NowUTC()
	for idx, ch := range seed.Channels {
		if ch.ID == "" {
			ch.ID = fmt.Sprintf("C%08d", idx+1)
		}
		ch.Name = strings.TrimPrefix(strings.TrimSpace(ch.Name), "#")
		if ch.CreatedAt == "" {
			ch.CreatedAt = now
		}
		if err := t.repo.Put(ctx, "channel", ch.ID, ch); err != nil {
			return err
		}
	}

	for idx, u := range seed.Users {
		if u.ID == "" {
			u.ID = fmt.Sprintf("U%08d", idx+1)
		}
		if err := t.repo.Put(ctx, "user", u.ID, u); err != nil {
			return err
		}
	}

	for _, msg := range seed.Messages {
		chID := t.resolveChannelIDLocked(ctx, msg.Channel)
		if chID == "" {
			chID = msg.Channel
		}
		msg.Channel = chID
		if msg.TS == "" {
			msg.TS = t.nextTSLocked()
		}
		if msg.User == "" {
			msg.User = "U00000001"
		}
		key := fmt.Sprintf("%s/%s", msg.Channel, msg.TS)
		if err := t.repo.Put(ctx, "message", key, msg); err != nil {
			return err
		}
	}

	return nil
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	methodName := strings.TrimPrefix(r.URL.Path, "/api/")
	methodName = strings.Trim(methodName, "/")

	switch methodName {
	case "", "api.test":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "simverse-slack"})
	case "auth.test":
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"url":     "https://slack." + t.tld + "/",
			"team":    "Simverse Lab",
			"user":    "simverse-bot",
			"team_id": "T00000001",
			"user_id": "U00000001",
		})
	case "conversations.list":
		t.handleConversationsList(w, r)
	case "conversations.create":
		t.handleConversationsCreate(w, r)
	case "conversations.info":
		t.handleConversationsInfo(w, r)
	case "conversations.history":
		t.handleConversationsHistory(w, r)
	case "conversations.archive":
		t.handleConversationsArchive(w, r)
	case "chat.postMessage":
		t.handleChatPostMessage(w, r)
	case "chat.update":
		t.handleChatUpdate(w, r)
	case "chat.delete":
		t.handleChatDelete(w, r)
	case "users.list":
		t.handleUsersList(w, r)
	case "users.info":
		t.handleUsersInfo(w, r)
	case "admin.users.session.reset", "admin.users.revoke":
		t.handleUserRevoke(w, r)
	case "events.list":
		t.handleEventsList(w, r)
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": "unknown_method",
		})
	}
}

func (t *Twin) handleConversationsList(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), "channel")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	channels := make([]Channel, 0, len(recs))
	for _, rec := range recs {
		var ch Channel
		if err := json.Unmarshal(rec.Payload, &ch); err == nil {
			channels = append(channels, ch)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channels": channels})
}

func (t *Twin) handleConversationsCreate(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	name := strings.TrimPrefix(strings.TrimSpace(params["name"]), "#")
	if name == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "invalid_name_required"})
		return
	}

	t.mu.Lock()
	ch := Channel{
		ID:        "C" + strings.ToUpper(strings.ReplaceAll(store.NewUUIDv7(), "-", "")[:8]),
		Name:      name,
		IsPrivate: params["is_private"] == "true",
		CreatedAt: store.NowUTC(),
	}
	err := t.repo.Put(r.Context(), "channel", ch.ID, ch)
	t.recordEventLocked(r.Context(), "channel_created", ch.ID, "", map[string]any{"name": ch.Name})
	t.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": ch})
}

func (t *Twin) handleConversationsInfo(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	chID := t.resolveChannelID(r.Context(), params["channel"])
	var ch Channel
	if err := t.repo.Get(r.Context(), "channel", chID, &ch); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "channel_not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": ch})
}

func (t *Twin) handleConversationsArchive(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	chID := t.resolveChannelIDLocked(r.Context(), params["channel"])
	var ch Channel
	if err := t.repo.Get(r.Context(), "channel", chID, &ch); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "channel_not_found"})
		return
	}
	ch.IsArchived = true
	_ = t.repo.Put(r.Context(), "channel", ch.ID, ch)
	t.recordEventLocked(r.Context(), "channel_archive", ch.ID, "", nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (t *Twin) handleConversationsHistory(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	chID := t.resolveChannelID(r.Context(), params["channel"])
	if chID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "channel_not_found"})
		return
	}
	recs, err := t.repo.List(r.Context(), "message")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	msgs := make([]Message, 0)
	for _, rec := range recs {
		var m Message
		if err := json.Unmarshal(rec.Payload, &m); err == nil && m.Channel == chID {
			msgs = append(msgs, m)
		}
	}
	sort.Slice(msgs, func(i, j int) bool { return msgs[i].TS > msgs[j].TS })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "messages": msgs})
}

func (t *Twin) handleChatPostMessage(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	target := params["channel"]
	text := params["text"]
	if target == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "channel_not_found"})
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	chID := t.resolveChannelIDLocked(r.Context(), target)
	if chID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "channel_not_found"})
		return
	}
	msg := Message{
		TS:       t.nextTSLocked(),
		Channel:  chID,
		User:     defaultString(params["user"], "U00000001"),
		Text:     text,
		ThreadTS: params["thread_ts"],
	}
	if err := t.repo.Put(r.Context(), "message", fmt.Sprintf("%s/%s", chID, msg.TS), msg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	t.recordEventLocked(r.Context(), "message", chID, msg.User, map[string]any{"ts": msg.TS, "text": msg.Text})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"channel": chID,
		"ts":      msg.TS,
		"message": msg,
	})
}

func (t *Twin) handleChatUpdate(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	chID := t.resolveChannelIDLocked(r.Context(), params["channel"])
	ts := params["ts"]
	key := fmt.Sprintf("%s/%s", chID, ts)
	var msg Message
	if err := t.repo.Get(r.Context(), "message", key, &msg); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "message_not_found"})
		return
	}
	msg.Text = params["text"]
	msg.UpdatedAt = store.NowUTC()
	_ = t.repo.Put(r.Context(), "message", key, msg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": chID, "ts": ts, "text": msg.Text})
}

func (t *Twin) handleChatDelete(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	chID := t.resolveChannelIDLocked(r.Context(), params["channel"])
	ts := params["ts"]
	deleted, _ := t.repo.Delete(r.Context(), "message", fmt.Sprintf("%s/%s", chID, ts))
	if !deleted {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "message_not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channel": chID, "ts": ts})
}

func (t *Twin) handleUsersList(w http.ResponseWriter, r *http.Request) {
	recs, _ := t.repo.List(r.Context(), "user")
	users := make([]User, 0, len(recs))
	for _, rec := range recs {
		var u User
		if err := json.Unmarshal(rec.Payload, &u); err == nil {
			users = append(users, u)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "members": users})
}

func (t *Twin) handleUsersInfo(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	uid := params["user"]
	var u User
	if err := t.repo.Get(r.Context(), "user", uid, &u); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "user_not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": u})
}

func (t *Twin) handleUserRevoke(w http.ResponseWriter, r *http.Request) {
	params := parseSlackParams(r)
	uid := defaultString(params["user_id"], params["user"])
	t.mu.Lock()
	defer t.mu.Unlock()
	var u User
	if err := t.repo.Get(r.Context(), "user", uid, &u); errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "user_not_found"})
		return
	}
	u.SessionRevoked = true
	_ = t.repo.Put(r.Context(), "user", u.ID, u)
	t.recordEventLocked(r.Context(), "user_session_revoked", "", u.ID, map[string]any{"user": u.Name})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": u})
}

func (t *Twin) handleEventsList(w http.ResponseWriter, r *http.Request) {
	recs, _ := t.repo.List(r.Context(), "event")
	events := make([]Event, 0, len(recs))
	for _, rec := range recs {
		var ev Event
		if err := json.Unmarshal(rec.Payload, &ev); err == nil {
			events = append(events, ev)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": events})
}

func (t *Twin) resolveChannelID(ctx context.Context, input string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.resolveChannelIDLocked(ctx, input)
}

func (t *Twin) resolveChannelIDLocked(ctx context.Context, input string) string {
	input = strings.TrimPrefix(strings.TrimSpace(input), "#")
	if input == "" {
		return ""
	}
	var ch Channel
	if err := t.repo.Get(ctx, "channel", input, &ch); err == nil {
		return ch.ID
	}
	recs, err := t.repo.List(ctx, "channel")
	if err != nil {
		return ""
	}
	for _, rec := range recs {
		var c Channel
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			if strings.EqualFold(c.Name, input) || strings.EqualFold(c.ID, input) {
				return c.ID
			}
		}
	}
	return ""
}

func (t *Twin) recordEventLocked(ctx context.Context, eventType, channel, user string, data map[string]any) {
	ev := Event{
		ID:        store.NewUUIDv7(),
		Type:      eventType,
		Channel:   channel,
		User:      user,
		Data:      data,
		CreatedAt: store.NowUTC(),
	}
	_ = t.repo.Put(ctx, "event", ev.ID, ev)
}

func (t *Twin) nextTSLocked() string {
	t.seq++
	return fmt.Sprintf("%d.%06d", time.Now().UTC().Unix(), t.seq)
}

func parseSlackParams(r *http.Request) map[string]string {
	out := make(map[string]string)
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			for k, v := range body {
				switch x := v.(type) {
				case string:
					out[k] = x
				case bool:
					if x {
						out[k] = "true"
					} else {
						out[k] = "false"
					}
				case float64:
					out[k] = fmt.Sprintf("%v", x)
				}
			}
		}
	} else {
		_ = r.ParseForm()
		for k, vals := range r.PostForm {
			if len(vals) > 0 {
				out[k] = vals[0]
			}
		}
	}
	return out
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
