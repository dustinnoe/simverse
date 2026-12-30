package trello

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

var defaultLabelColors = []string{"green", "yellow", "orange", "red", "purple", "blue"}

// Twin implements the Trello REST API v1 SaaS twin (trello.<tld>, api.trello.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	seq      int64
}

// New creates a new Trello SaaS twin backed by the unified Simverse store.
func New(tld string, st *store.Store) *Twin {
	if strings.TrimSpace(tld) == "" {
		tld = "simverse"
	}
	repo := st.NewRepository("trello")
	defaults := []saasutil.Credential{
		{
			ID:           "default-trello-key-token",
			Kind:         saasutil.AuthKindKeyToken,
			Key:          DefaultAPIKey,
			Token:        DefaultAPIToken,
			ClientSecret: DefaultAPISecret,
			Owner:        DefaultMemberUsername,
			Email:        DefaultMemberEmail,
			Scopes:       []string{"read", "write", "account"},
			Metadata: map[string]string{
				"secret":    DefaultAPISecret,
				"member_id": DefaultMemberID,
			},
		},
	}
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the twin's canonical Simverse identifier.
func (t *Twin) Name() string { return "trello" }

// Hostnames returns the virtual hostnames routed to this twin.
func (t *Twin) Hostnames() []string {
	return []string{
		"trello." + t.tld,
		"api.trello." + t.tld,
	}
}

// Handler returns the HTTP handler serving the Trello REST API v1.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset clears all persisted Trello domain records and credentials.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// ComputeWebhookSignature calculates Trello's documented X-Trello-Webhook signature:
// base64(HMAC-SHA1(secret, body + callbackURL)).
func ComputeWebhookSignature(secret string, body []byte, callbackURL string) string {
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write(body)
	_, _ = mac.Write([]byte(callbackURL))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// WebhookDeliveries returns all recorded outbound webhook deliveries for inspection.
func (t *Twin) WebhookDeliveries(ctx context.Context) ([]saasutil.WebhookDelivery, error) {
	return t.webhooks.ListDeliveries(ctx)
}

// AuthStore exposes the twin's persistent credential store for testing and administration.
func (t *Twin) AuthStore() *saasutil.AuthStore {
	return t.auth
}

// Seed populates initial Trello credentials, members, boards, lists, labels, cards,
// checklists, actions/comments, and webhooks from scenario YAML/JSON data.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindKeyToken); err != nil {
		return fmt.Errorf("seed trello auth: %w", err)
	}
	// Ensure shorthand token entries without an explicit key pair with DefaultAPIKey.
	if storedCreds, err := t.auth.ListStored(ctx); err == nil {
		for _, c := range storedCreds {
			if c.Kind == saasutil.AuthKindKeyToken && c.Key == "" && c.Token != "" {
				c.Key = DefaultAPIKey
				if c.ClientSecret == "" {
					c.ClientSecret = DefaultAPISecret
				}
				if err := t.auth.Put(ctx, c); err != nil {
					return fmt.Errorf("normalize seeded trello credential: %w", err)
				}
			}
		}
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedCheckItem struct {
		ID    string  `json:"id"`
		Name  string  `json:"name"`
		State string  `json:"state"`
		Pos   float64 `json:"pos"`
	}
	type seedChecklist struct {
		ID         string          `json:"id"`
		Name       string          `json:"name"`
		IDBoard    string          `json:"idBoard"`
		IDCard     string          `json:"idCard"`
		Pos        float64         `json:"pos"`
		CheckItems []seedCheckItem `json:"checkItems"`
	}
	type seedComment struct {
		ID       string `json:"id"`
		IDCard   string `json:"idCard"`
		Text     string `json:"text"`
		Date     string `json:"date"`
		MemberID string `json:"idMemberCreator"`
	}
	type seedCard struct {
		ID          string          `json:"id"`
		Name        string          `json:"name"`
		Desc        string          `json:"desc"`
		Closed      bool            `json:"closed"`
		IDBoard     string          `json:"idBoard"`
		IDList      string          `json:"idList"`
		IDShort     int             `json:"idShort"`
		Pos         float64         `json:"pos"`
		Due         *string         `json:"due"`
		DueComplete bool            `json:"dueComplete"`
		IDMembers   []string        `json:"idMembers"`
		IDLabels    []string        `json:"idLabels"`
		ShortLink   string          `json:"shortLink"`
		Checklists  []seedChecklist `json:"checklists"`
		Comments    []seedComment   `json:"comments"`
	}
	type seedList struct {
		ID         string     `json:"id"`
		Name       string     `json:"name"`
		Closed     bool       `json:"closed"`
		IDBoard    string     `json:"idBoard"`
		Pos        float64    `json:"pos"`
		Subscribed bool       `json:"subscribed"`
		Cards      []seedCard `json:"cards"`
	}
	type seedLabel struct {
		ID      string `json:"id"`
		IDBoard string `json:"idBoard"`
		Name    string `json:"name"`
		Color   string `json:"color"`
	}
	type seedBoard struct {
		ID             string            `json:"id"`
		Name           string            `json:"name"`
		Desc           string            `json:"desc"`
		Closed         bool              `json:"closed"`
		IDOrganization string            `json:"idOrganization"`
		Pinned         bool              `json:"pinned"`
		Starred        bool              `json:"starred"`
		ShortLink      string            `json:"shortLink"`
		IDMembers      []string          `json:"idMembers"`
		Prefs          map[string]any    `json:"prefs"`
		LabelNames     map[string]string `json:"labelNames"`
		Labels         []seedLabel       `json:"labels"`
		Lists          []seedList        `json:"lists"`
		Cards          []seedCard        `json:"cards"`
	}
	type seedWebhook struct {
		ID          string `json:"id"`
		Description string `json:"description"`
		IDModel     string `json:"idModel"`
		CallbackURL string `json:"callbackURL"`
		Active      *bool  `json:"active"`
		Secret      string `json:"secret"`
		APIKey      string `json:"apiKey"`
		Token       string `json:"token"`
	}

	var seed struct {
		Members    []Member        `json:"members"`
		Boards     []seedBoard     `json:"boards"`
		Labels     []seedLabel     `json:"labels"`
		Lists      []seedList      `json:"lists"`
		Cards      []seedCard      `json:"cards"`
		Checklists []seedChecklist `json:"checklists"`
		Comments   []seedComment   `json:"comments"`
		Webhooks   []seedWebhook   `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode trello seed: %w", err)
	}

	now := store.NowUTC()

	// Seed members first.
	for _, m := range seed.Members {
		if m.ID == "" {
			m.ID = newTrelloID()
		}
		if m.Username == "" {
			m.Username = slugify(m.FullName)
			if m.Username == "" {
				m.Username = "member_" + m.ID[:6]
			}
		}
		if m.FullName == "" {
			m.FullName = m.Username
		}
		if m.Initials == "" {
			m.Initials = computeInitials(m.FullName)
		}
		if m.MemberType == "" {
			m.MemberType = "normal"
		}
		if m.URL == "" {
			m.URL = fmt.Sprintf("https://trello.%s/%s", t.tld, m.Username)
		}
		if m.IDBoards == nil {
			m.IDBoards = []string{}
		}
		m.Confirmed = true
		if err := t.repo.Put(ctx, kindMember, m.ID, m); err != nil {
			return err
		}
	}

	saveLabel := func(sl seedLabel, fallbackBoardID string) error {
		boardID := firstNonEmpty(sl.IDBoard, fallbackBoardID)
		if boardID == "" {
			return fmt.Errorf("seeded label %q missing idBoard", sl.Name)
		}
		lbl := Label{
			ID:      firstNonEmpty(sl.ID, newTrelloID()),
			IDBoard: boardID,
			Name:    sl.Name,
			Color:   sl.Color,
		}
		return t.repo.Put(ctx, kindLabel, lbl.ID, lbl)
	}

	saveChecklist := func(sc seedChecklist, fallbackBoardID, fallbackCardID string, idx int) error {
		cardID := firstNonEmpty(sc.IDCard, fallbackCardID)
		if cardID == "" {
			return fmt.Errorf("seeded checklist %q missing idCard", sc.Name)
		}
		boardID := firstNonEmpty(sc.IDBoard, fallbackBoardID)
		if boardID == "" {
			if card, err := t.getCard(ctx, cardID); err == nil {
				boardID = card.IDBoard
			}
		}
		clID := firstNonEmpty(sc.ID, newTrelloID())
		pos := sc.Pos
		if pos == 0 {
			pos = float64(idx+1) * posStep
		}
		items := make([]CheckItem, 0, len(sc.CheckItems))
		for i, ci := range sc.CheckItems {
			state := ci.State
			if state != "complete" {
				state = "incomplete"
			}
			ciPos := ci.Pos
			if ciPos == 0 {
				ciPos = float64(i+1) * posStep
			}
			items = append(items, CheckItem{
				ID:          firstNonEmpty(ci.ID, newTrelloID()),
				Name:        ci.Name,
				State:       state,
				IDChecklist: clID,
				Pos:         ciPos,
			})
		}
		cl := Checklist{
			ID:         clID,
			Name:       firstNonEmpty(sc.Name, "Checklist"),
			IDBoard:    boardID,
			IDCard:     cardID,
			Pos:        pos,
			CheckItems: items,
		}
		return t.repo.Put(ctx, kindChecklist, cl.ID, cl)
	}

	saveComment := func(sc seedComment, fallbackCard *Card) error {
		var card Card
		if fallbackCard != nil {
			card = *fallbackCard
		} else {
			c, err := t.getCard(ctx, sc.IDCard)
			if err != nil {
				return fmt.Errorf("seeded comment card %q: %w", sc.IDCard, err)
			}
			card = c
		}
		creator := t.resolveMemberByIDOrDefault(ctx, sc.MemberID)
		date := firstNonEmpty(sc.Date, now)
		act := Action{
			ID:              firstNonEmpty(sc.ID, newTrelloID()),
			IDMemberCreator: creator.ID,
			Type:            "commentCard",
			Date:            date,
			Data: map[string]any{
				"text": sc.Text,
				"card": map[string]any{
					"id":        card.ID,
					"name":      card.Name,
					"idShort":   card.IDShort,
					"shortLink": card.ShortLink,
				},
				"board": map[string]any{
					"id": card.IDBoard,
				},
				"list": map[string]any{
					"id": card.IDList,
				},
			},
			MemberCreator: memberToCreator(creator),
		}
		t.seq++
		return t.repo.Put(ctx, kindAction, act.ID, storedAction{
			Action:  act,
			CardID:  card.ID,
			BoardID: card.IDBoard,
			ListID:  card.IDList,
			Seq:     t.seq,
		})
	}

	saveCard := func(sc seedCard, fallbackBoardID, fallbackListID string, idx int) error {
		listID := firstNonEmpty(sc.IDList, fallbackListID)
		boardID := firstNonEmpty(sc.IDBoard, fallbackBoardID)
		if boardID == "" && listID != "" {
			if lst, err := t.getList(ctx, listID); err == nil {
				boardID = lst.IDBoard
			}
		}
		if listID == "" {
			return fmt.Errorf("seeded card %q missing idList", sc.Name)
		}
		cardID := firstNonEmpty(sc.ID, newTrelloID())
		shortLink := firstNonEmpty(sc.ShortLink, shortLinkFromID(cardID))
		idShort := sc.IDShort
		if boardID != "" {
			if sb, err := t.getStoredBoard(ctx, boardID); err == nil {
				if idShort <= 0 {
					sb.NextCardShortID++
					idShort = sb.NextCardShortID
				} else if idShort > sb.NextCardShortID {
					sb.NextCardShortID = idShort
				}
				_ = t.repo.Put(ctx, kindBoard, sb.Board.ID, sb)
			}
		}
		if idShort <= 0 {
			idShort = idx + 1
		}
		pos := sc.Pos
		if pos == 0 {
			pos = float64(idx+1) * posStep
		}
		card := Card{
			ID:               cardID,
			Name:             sc.Name,
			Desc:             sc.Desc,
			Closed:           sc.Closed,
			IDBoard:          boardID,
			IDList:           listID,
			IDShort:          idShort,
			Pos:              pos,
			Due:              sc.Due,
			DueComplete:      sc.DueComplete,
			IDMembers:        nonNilSlice(sc.IDMembers),
			IDLabels:         nonNilSlice(sc.IDLabels),
			IDChecklists:     []string{},
			ShortLink:        shortLink,
			URL:              t.cardURL(shortLink, idShort, sc.Name),
			ShortURL:         t.cardShortURL(shortLink),
			DateLastActivity: now,
		}
		if err := t.repo.Put(ctx, kindCard, card.ID, card); err != nil {
			return err
		}
		for i, cl := range sc.Checklists {
			if err := saveChecklist(cl, card.IDBoard, card.ID, i); err != nil {
				return err
			}
		}
		for _, cm := range sc.Comments {
			if err := saveComment(cm, &card); err != nil {
				return err
			}
		}
		return nil
	}

	saveList := func(sl seedList, fallbackBoardID string, idx int) error {
		boardID := firstNonEmpty(sl.IDBoard, fallbackBoardID)
		if boardID == "" {
			return fmt.Errorf("seeded list %q missing idBoard", sl.Name)
		}
		pos := sl.Pos
		if pos == 0 {
			pos = float64(idx+1) * posStep
		}
		lst := List{
			ID:         firstNonEmpty(sl.ID, newTrelloID()),
			Name:       sl.Name,
			Closed:     sl.Closed,
			IDBoard:    boardID,
			Pos:        pos,
			Subscribed: sl.Subscribed,
		}
		if err := t.repo.Put(ctx, kindList, lst.ID, lst); err != nil {
			return err
		}
		for i, c := range sl.Cards {
			if err := saveCard(c, boardID, lst.ID, i); err != nil {
				return err
			}
		}
		return nil
	}

	// Seed boards and nested labels/lists/cards.
	for _, b := range seed.Boards {
		boardID := firstNonEmpty(b.ID, newTrelloID())
		shortLink := firstNonEmpty(b.ShortLink, shortLinkFromID(boardID))
		members := nonNilSlice(b.IDMembers)
		if len(members) == 0 {
			members = []string{DefaultMemberID}
		}
		labelNames := b.LabelNames
		if labelNames == nil {
			labelNames = defaultLabelNamesMap()
		}
		prefs := b.Prefs
		if prefs == nil {
			prefs = defaultBoardPrefs()
		}
		sb := storedBoard{
			Board: Board{
				ID:               boardID,
				Name:             b.Name,
				Desc:             b.Desc,
				Closed:           b.Closed,
				IDOrganization:   b.IDOrganization,
				Pinned:           b.Pinned,
				Starred:          b.Starred,
				ShortLink:        shortLink,
				URL:              t.boardURL(shortLink, b.Name),
				ShortURL:         t.boardShortURL(shortLink),
				Prefs:            prefs,
				LabelNames:       labelNames,
				DateLastActivity: now,
			},
			IDMembers: members,
		}
		if err := t.repo.Put(ctx, kindBoard, sb.Board.ID, sb); err != nil {
			return err
		}
		for _, lbl := range b.Labels {
			if err := saveLabel(lbl, boardID); err != nil {
				return err
			}
		}
		for i, lst := range b.Lists {
			if err := saveList(lst, boardID, i); err != nil {
				return err
			}
		}
		for i, c := range b.Cards {
			if err := saveCard(c, boardID, "", i); err != nil {
				return err
			}
		}
	}

	// Seed top-level labels, lists, cards, checklists, comments, webhooks.
	for _, lbl := range seed.Labels {
		if err := saveLabel(lbl, ""); err != nil {
			return err
		}
	}
	for i, lst := range seed.Lists {
		if err := saveList(lst, "", i); err != nil {
			return err
		}
	}
	for i, c := range seed.Cards {
		if err := saveCard(c, "", "", i); err != nil {
			return err
		}
	}
	for i, cl := range seed.Checklists {
		if err := saveChecklist(cl, "", "", i); err != nil {
			return err
		}
	}
	for _, cm := range seed.Comments {
		if err := saveComment(cm, nil); err != nil {
			return err
		}
	}
	for _, wh := range seed.Webhooks {
		active := true
		if wh.Active != nil {
			active = *wh.Active
		}
		secret := firstNonEmpty(wh.Secret, DefaultAPISecret)
		sh := storedWebhook{
			Webhook: Webhook{
				ID:          firstNonEmpty(wh.ID, newTrelloID()),
				Description: wh.Description,
				IDModel:     wh.IDModel,
				CallbackURL: wh.CallbackURL,
				Active:      active,
			},
			APIKey: firstNonEmpty(wh.APIKey, DefaultAPIKey),
			Token:  firstNonEmpty(wh.Token, DefaultAPIToken),
			Secret: secret,
		}
		if err := t.repo.Put(ctx, kindWebhook, sh.Webhook.ID, sh); err != nil {
			return err
		}
	}

	return nil
}

// ---------- HTTP Routing & Authentication ----------

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if len(path) > 1 {
		path = strings.TrimRight(path, "/")
	}

	// Parse body params once on methods that may carry a body so both auth and handlers can read them.
	bodyParams := map[string]any{}
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		parsed, err := saasutil.ParseFormOrJSON(r)
		if err != nil {
			writeTrelloError(w, http.StatusBadRequest, "invalid request body", "ERROR")
			return
		}
		bodyParams = parsed
	}

	// Build unified parameter map: bodyParams overlaid by query parameters.
	params := make(map[string]any, len(bodyParams)+len(r.URL.Query()))
	for k, v := range bodyParams {
		params[k] = v
	}
	for k, vals := range r.URL.Query() {
		if len(vals) == 1 {
			params[k] = vals[0]
		} else if len(vals) > 1 {
			params[k] = vals
		}
	}

	// Every /1/... route requires Trello authentication (key+token or OAuth 1.0 header).
	if !strings.HasPrefix(path, "/1/") && path != "/1" {
		writeTrelloError(w, http.StatusNotFound, "Cannot "+r.Method+" "+r.URL.Path, "NOT_FOUND")
		return
	}

	cred, ok := t.authenticate(w, r, bodyParams)
	if !ok {
		return
	}

	sub := strings.TrimPrefix(path, "/1")
	segs := splitSegments(sub)
	if len(segs) == 0 {
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
		return
	}

	switch segs[0] {
	case "members":
		t.routeMembers(w, r, cred, segs[1:])
	case "boards":
		t.routeBoards(w, r, cred, segs[1:], params)
	case "lists":
		t.routeLists(w, r, cred, segs[1:], params)
	case "cards":
		t.routeCards(w, r, cred, segs[1:], params)
	case "checklists":
		t.routeChecklists(w, r, cred, segs[1:], params)
	case "labels":
		t.routeLabels(w, r, cred, segs[1:], params)
	case "search":
		t.routeSearch(w, r, segs[1:])
	case "webhooks":
		t.routeWebhooks(w, r, cred, segs[1:], params)
	case "tokens":
		t.routeTokens(w, r, cred, segs[1:], params)
	default:
		writeTrelloError(w, http.StatusNotFound, "Cannot "+r.Method+" "+r.URL.Path, "NOT_FOUND")
	}
}

func (t *Twin) authenticate(w http.ResponseWriter, r *http.Request, bodyParams map[string]any) (saasutil.Credential, bool) {
	ctx := r.Context()
	var key, token string

	if rawAuth := strings.TrimSpace(r.Header.Get("Authorization")); rawAuth != "" {
		scheme, val := saasutil.ParseAuthHeader(r)
		if !strings.EqualFold(scheme, "OAuth") {
			// Trello does NOT accept Bearer, Basic, or other Authorization schemes.
			writeTrelloError(w, http.StatusUnauthorized, "invalid key", "UNAUTHORIZED")
			return saasutil.Credential{}, false
		}
		oauthParams := parseOAuthHeaderParams(val)
		key = strings.TrimSpace(oauthParams["oauth_consumer_key"])
		token = strings.TrimSpace(oauthParams["oauth_token"])
	} else {
		q := r.URL.Query()
		key = strings.TrimSpace(q.Get("key"))
		token = strings.TrimSpace(q.Get("token"))
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			if key == "" {
				key = saasutil.StringParam(bodyParams, "key")
			}
			if token == "" {
				token = saasutil.StringParam(bodyParams, "token")
			}
		}
	}

	if key == "" {
		writeTrelloError(w, http.StatusUnauthorized, "invalid key", "UNAUTHORIZED")
		return saasutil.Credential{}, false
	}

	if cred, valid := t.auth.ValidateKeyPair(ctx, key, token, saasutil.AuthKindKeyToken, saasutil.AuthKindAPIKey); valid {
		return cred, true
	}

	// Distinguish "invalid key" vs "invalid token" per Trello REST API v1.
	creds, err := t.auth.ListEffective(ctx)
	if err == nil {
		for _, c := range creds {
			if !strings.EqualFold(c.Kind, saasutil.AuthKindKeyToken) && !strings.EqualFold(c.Kind, saasutil.AuthKindAPIKey) {
				continue
			}
			if c.Key == key || c.Email == key || c.Username == key {
				writeTrelloError(w, http.StatusUnauthorized, "invalid token", "UNAUTHORIZED")
				return saasutil.Credential{}, false
			}
		}
	}

	writeTrelloError(w, http.StatusUnauthorized, "invalid key", "UNAUTHORIZED")
	return saasutil.Credential{}, false
}

func parseOAuthHeaderParams(val string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(part[:eq])
		v := strings.TrimSpace(part[eq+1:])
		v = strings.Trim(v, `"`)
		if unescaped, err := url.QueryUnescape(v); err == nil {
			v = unescaped
		}
		out[k] = v
	}
	return out
}

// ---------- Members Routes ----------

func (t *Twin) routeMembers(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string) {
	if len(segs) == 0 {
		writeTrelloError(w, http.StatusNotFound, "member not found", "NOT_FOUND")
		return
	}
	if r.Method != http.MethodGet {
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	member, err := t.resolveMemberParam(ctx, segs[0], cred)
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "model not found", "NOT_FOUND")
		return
	}

	switch len(segs) {
	case 1:
		// GET /1/members/me or GET /1/members/{idOrUsername}
		member.IDBoards = t.memberBoardIDs(ctx, member.ID)
		saasutil.WriteJSON(w, http.StatusOK, member)
	case 2:
		if segs[1] == "boards" {
			// GET /1/members/me/boards or GET /1/members/{idOrUsername}/boards
			filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
			if filter == "" {
				filter = "all"
			}
			boards := t.listMemberBoards(ctx, member.ID, filter)
			saasutil.WriteJSON(w, http.StatusOK, boards)
			return
		}
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
	default:
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
	}
}

// ---------- Boards Routes ----------

func (t *Twin) routeBoards(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// /1/boards
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
			if filter == "" {
				filter = "all"
			}
			sbs := t.listStoredBoards(ctx)
			out := make([]Board, 0, len(sbs))
			for _, sb := range sbs {
				if matchesOpenClosedFilter(sb.Board.Closed, filter) {
					out = append(out, sb.Board)
				}
			}
			saasutil.WriteJSON(w, http.StatusOK, out)
		case http.MethodPost:
			t.handleCreateBoard(ctx, w, cred, params)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	boardID := segs[0]
	sb, err := t.findStoredBoard(ctx, boardID)
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "The requested resource was not found.", "NOT_FOUND")
		return
	}

	// /1/boards/{id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			saasutil.WriteJSON(w, http.StatusOK, sb.Board)
		case http.MethodPut:
			t.handleUpdateBoard(ctx, w, cred, sb, params)
		case http.MethodDelete:
			t.handleDeleteBoard(ctx, w, sb)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	// /1/boards/{id}/{subresource}[/{filter}]
	sub := segs[1]
	switch sub {
	case "lists":
		if r.Method == http.MethodGet && (len(segs) == 2 || len(segs) == 3) {
			filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
			if len(segs) == 3 {
				filter = strings.ToLower(segs[2])
			}
			if filter == "" {
				filter = "open"
			}
			lists := t.listBoardLists(ctx, sb.Board.ID, filter)
			saasutil.WriteJSON(w, http.StatusOK, lists)
			return
		}
		if r.Method == http.MethodPost && len(segs) == 2 {
			t.handleCreateList(ctx, w, cred, sb.Board.ID, params)
			return
		}
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")

	case "cards":
		if r.Method == http.MethodGet && (len(segs) == 2 || len(segs) == 3) {
			filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
			if len(segs) == 3 {
				filter = strings.ToLower(segs[2])
			}
			if filter == "" {
				filter = "open"
			}
			cards := t.listBoardCards(ctx, sb.Board.ID, filter)
			saasutil.WriteJSON(w, http.StatusOK, cards)
			return
		}
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")

	case "labels":
		if len(segs) != 2 {
			writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
			return
		}
		switch r.Method {
		case http.MethodGet:
			labels := t.listBoardLabels(ctx, sb.Board.ID)
			saasutil.WriteJSON(w, http.StatusOK, labels)
		case http.MethodPost:
			t.handleCreateLabel(ctx, w, sb.Board.ID, params)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}

	case "actions":
		if r.Method != http.MethodGet || len(segs) != 2 {
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
			return
		}
		filter := strings.TrimSpace(r.URL.Query().Get("filter"))
		limit := saasutil.IntQuery(r, "limit", 50, 1000)
		actions := t.listActions(ctx, "", sb.Board.ID, filter, limit)
		saasutil.WriteJSON(w, http.StatusOK, actions)

	case "members":
		if r.Method != http.MethodGet || len(segs) != 2 {
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
			return
		}
		out := make([]Member, 0, len(sb.IDMembers))
		for _, mid := range sb.IDMembers {
			m := t.resolveMemberByIDOrDefault(ctx, mid)
			m.IDBoards = t.memberBoardIDs(ctx, m.ID)
			out = append(out, m)
		}
		saasutil.WriteJSON(w, http.StatusOK, out)

	default:
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
	}
}

func (t *Twin) handleCreateBoard(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, params map[string]any) {
	name := saasutil.StringParam(params, "name")
	if name == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
		return
	}
	defaultLists := true
	if v, ok, valid := parseBoolParam(params, "defaultLists"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for defaultLists", "ERROR")
			return
		}
		defaultLists = v
	}
	defaultLabels := true
	if v, ok, valid := parseBoolParam(params, "defaultLabels"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for defaultLabels", "ERROR")
			return
		}
		defaultLabels = v
	}

	creator := t.resolveMemberForCred(ctx, cred)
	now := store.NowUTC()
	id := newTrelloID()
	shortLink := shortLinkFromID(id)
	sb := storedBoard{
		Board: Board{
			ID:               id,
			Name:             name,
			Desc:             saasutil.StringParam(params, "desc"),
			Closed:           false,
			IDOrganization:   saasutil.StringParam(params, "idOrganization"),
			ShortLink:        shortLink,
			URL:              t.boardURL(shortLink, name),
			ShortURL:         t.boardShortURL(shortLink),
			Prefs:            defaultBoardPrefs(),
			LabelNames:       defaultLabelNamesMap(),
			DateLastActivity: now,
		},
		IDMembers: []string{creator.ID},
	}
	if err := t.repo.Put(ctx, kindBoard, sb.Board.ID, sb); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}

	if defaultLists {
		for i, lname := range []string{"To Do", "Doing", "Done"} {
			lst := List{
				ID:      newTrelloID(),
				Name:    lname,
				IDBoard: sb.Board.ID,
				Pos:     float64(i+1) * posStep,
			}
			_ = t.repo.Put(ctx, kindList, lst.ID, lst)
		}
	}
	if defaultLabels {
		for _, color := range defaultLabelColors {
			lbl := Label{
				ID:      newTrelloID(),
				IDBoard: sb.Board.ID,
				Name:    "",
				Color:   color,
			}
			_ = t.repo.Put(ctx, kindLabel, lbl.ID, lbl)
		}
	}

	act := t.recordAction(ctx, creator, "createBoard", "", sb.Board.ID, "", map[string]any{
		"board": map[string]any{
			"id":        sb.Board.ID,
			"name":      sb.Board.Name,
			"shortLink": sb.Board.ShortLink,
		},
	})
	t.dispatchWebhooks(ctx, []string{sb.Board.ID, creator.ID}, act)

	saasutil.WriteJSON(w, http.StatusOK, sb.Board)
}

func (t *Twin) handleUpdateBoard(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, sb storedBoard, params map[string]any) {
	old := map[string]any{}
	if _, ok := params["name"]; ok {
		name := saasutil.StringParam(params, "name")
		if name == "" {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
			return
		}
		if name != sb.Board.Name {
			old["name"] = sb.Board.Name
			sb.Board.Name = name
			sb.Board.URL = t.boardURL(sb.Board.ShortLink, sb.Board.Name)
		}
	}
	if _, ok := params["desc"]; ok {
		desc := saasutil.StringParam(params, "desc")
		if desc != sb.Board.Desc {
			old["desc"] = sb.Board.Desc
			sb.Board.Desc = desc
		}
	}
	if v, ok, valid := parseBoolParam(params, "closed"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for closed", "ERROR")
			return
		}
		if v != sb.Board.Closed {
			old["closed"] = sb.Board.Closed
			sb.Board.Closed = v
		}
	}
	if v, ok, valid := parseBoolParam(params, "pinned"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for pinned", "ERROR")
			return
		}
		sb.Board.Pinned = v
	}
	if v, ok, valid := parseBoolParam(params, "starred"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for starred", "ERROR")
			return
		}
		sb.Board.Starred = v
	}
	if _, ok := params["idOrganization"]; ok {
		sb.Board.IDOrganization = saasutil.StringParam(params, "idOrganization")
	}

	sb.Board.DateLastActivity = store.NowUTC()
	if err := t.repo.Put(ctx, kindBoard, sb.Board.ID, sb); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}

	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "updateBoard", "", sb.Board.ID, "", map[string]any{
		"board": map[string]any{
			"id":        sb.Board.ID,
			"name":      sb.Board.Name,
			"shortLink": sb.Board.ShortLink,
		},
		"old": old,
	})
	t.dispatchWebhooks(ctx, []string{sb.Board.ID}, act)

	saasutil.WriteJSON(w, http.StatusOK, sb.Board)
}

func (t *Twin) handleDeleteBoard(ctx context.Context, w http.ResponseWriter, sb storedBoard) {
	boardID := sb.Board.ID
	_, _ = t.repo.Delete(ctx, kindBoard, boardID)

	// Cascade delete lists, cards, labels, checklists, and actions belonging to the board.
	for _, lst := range t.listBoardLists(ctx, boardID, "all") {
		_, _ = t.repo.Delete(ctx, kindList, lst.ID)
	}
	for _, c := range t.listBoardCardsRaw(ctx, boardID) {
		_, _ = t.repo.Delete(ctx, kindCard, c.ID)
	}
	for _, lbl := range t.listBoardLabels(ctx, boardID) {
		_, _ = t.repo.Delete(ctx, kindLabel, lbl.ID)
	}
	if recs, err := t.repo.List(ctx, kindChecklist); err == nil {
		for _, rec := range recs {
			var cl Checklist
			if json.Unmarshal(rec.Payload, &cl) == nil && cl.IDBoard == boardID {
				_, _ = t.repo.Delete(ctx, kindChecklist, cl.ID)
			}
		}
	}
	if recs, err := t.repo.List(ctx, kindAction); err == nil {
		for _, rec := range recs {
			var sa storedAction
			if json.Unmarshal(rec.Payload, &sa) == nil && sa.BoardID == boardID {
				_, _ = t.repo.Delete(ctx, kindAction, sa.Action.ID)
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"_value": nil})
}

// ---------- Lists Routes ----------

func (t *Twin) routeLists(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// POST /1/lists
	if len(segs) == 0 {
		if r.Method != http.MethodPost {
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
			return
		}
		boardID := saasutil.StringParam(params, "idBoard")
		if boardID == "" {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for idBoard", "ERROR")
			return
		}
		sb, err := t.findStoredBoard(ctx, boardID)
		if err != nil {
			writeTrelloError(w, http.StatusNotFound, "board not found", "NOT_FOUND")
			return
		}
		t.handleCreateList(ctx, w, cred, sb.Board.ID, params)
		return
	}

	listID := segs[0]
	lst, err := t.getList(ctx, listID)
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "The requested resource was not found.", "NOT_FOUND")
		return
	}

	// /1/lists/{id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			saasutil.WriteJSON(w, http.StatusOK, lst)
		case http.MethodPut:
			t.handleUpdateList(ctx, w, cred, lst, params)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	// /1/lists/{id}/{subresource}
	if len(segs) == 2 {
		switch segs[1] {
		case "closed":
			if r.Method != http.MethodPut {
				writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
				return
			}
			val, ok, valid := parseBoolParam(params, "value")
			if !ok {
				val, ok, valid = parseBoolParam(params, "closed")
			}
			if !ok || !valid {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for value", "ERROR")
				return
			}
			oldClosed := lst.Closed
			lst.Closed = val
			if err := t.repo.Put(ctx, kindList, lst.ID, lst); err != nil {
				writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
				return
			}
			creator := t.resolveMemberForCred(ctx, cred)
			act := t.recordAction(ctx, creator, "updateList", "", lst.IDBoard, lst.ID, map[string]any{
				"list":  map[string]any{"id": lst.ID, "name": lst.Name, "closed": lst.Closed},
				"board": map[string]any{"id": lst.IDBoard},
				"old":   map[string]any{"closed": oldClosed},
			})
			t.dispatchWebhooks(ctx, []string{lst.ID, lst.IDBoard}, act)
			saasutil.WriteJSON(w, http.StatusOK, lst)
			return

		case "cards":
			if r.Method != http.MethodGet {
				writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
				return
			}
			filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("filter")))
			if filter == "" {
				filter = "open"
			}
			cards := t.listListCards(ctx, lst.ID, filter)
			saasutil.WriteJSON(w, http.StatusOK, cards)
			return
		}
	}

	writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
}

func (t *Twin) handleCreateList(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, boardID string, params map[string]any) {
	name := saasutil.StringParam(params, "name")
	if name == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
		return
	}
	existing := t.listBoardLists(ctx, boardID, "all")
	positions := make([]float64, 0, len(existing))
	for _, l := range existing {
		positions = append(positions, l.Pos)
	}
	pos, ok := resolvePosition(params, "pos", positions, "top")
	if !ok {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
		return
	}

	lst := List{
		ID:         newTrelloID(),
		Name:       name,
		Closed:     false,
		IDBoard:    boardID,
		Pos:        pos,
		Subscribed: false,
	}
	if err := t.repo.Put(ctx, kindList, lst.ID, lst); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}
	t.touchBoardActivity(ctx, boardID)

	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "createList", "", boardID, lst.ID, map[string]any{
		"list":  map[string]any{"id": lst.ID, "name": lst.Name},
		"board": map[string]any{"id": boardID},
	})
	t.dispatchWebhooks(ctx, []string{lst.ID, boardID}, act)

	saasutil.WriteJSON(w, http.StatusOK, lst)
}

func (t *Twin) handleUpdateList(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, lst List, params map[string]any) {
	old := map[string]any{}
	if _, ok := params["name"]; ok {
		name := saasutil.StringParam(params, "name")
		if name == "" {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
			return
		}
		if name != lst.Name {
			old["name"] = lst.Name
			lst.Name = name
		}
	}
	if v, ok, valid := parseBoolParam(params, "closed"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for closed", "ERROR")
			return
		}
		if v != lst.Closed {
			old["closed"] = lst.Closed
			lst.Closed = v
		}
	}
	if v, ok, valid := parseBoolParam(params, "subscribed"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for subscribed", "ERROR")
			return
		}
		lst.Subscribed = v
	}
	if _, ok := params["pos"]; ok {
		existing := t.listBoardLists(ctx, lst.IDBoard, "all")
		positions := make([]float64, 0, len(existing))
		for _, l := range existing {
			if l.ID != lst.ID {
				positions = append(positions, l.Pos)
			}
		}
		pos, valid := resolvePosition(params, "pos", positions, "bottom")
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
			return
		}
		old["pos"] = lst.Pos
		lst.Pos = pos
	}
	if _, ok := params["idBoard"]; ok {
		targetBoardID := saasutil.StringParam(params, "idBoard")
		if targetBoardID != "" && targetBoardID != lst.IDBoard {
			targetBoard, err := t.findStoredBoard(ctx, targetBoardID)
			if err != nil {
				writeTrelloError(w, http.StatusNotFound, "board not found", "NOT_FOUND")
				return
			}
			old["idBoard"] = lst.IDBoard
			lst.IDBoard = targetBoard.Board.ID
		}
	}

	if err := t.repo.Put(ctx, kindList, lst.ID, lst); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}
	t.touchBoardActivity(ctx, lst.IDBoard)

	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "updateList", "", lst.IDBoard, lst.ID, map[string]any{
		"list":  map[string]any{"id": lst.ID, "name": lst.Name, "closed": lst.Closed},
		"board": map[string]any{"id": lst.IDBoard},
		"old":   old,
	})
	t.dispatchWebhooks(ctx, []string{lst.ID, lst.IDBoard}, act)

	saasutil.WriteJSON(w, http.StatusOK, lst)
}

// ---------- Cards Routes ----------

func (t *Twin) routeCards(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// POST /1/cards
	if len(segs) == 0 {
		if r.Method != http.MethodPost {
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
			return
		}
		t.handleCreateCard(ctx, w, cred, params)
		return
	}

	card, err := t.findCard(ctx, segs[0])
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "card not found", "NOT_FOUND")
		return
	}

	// /1/cards/{id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.enrichCard(ctx, &card)
			saasutil.WriteJSON(w, http.StatusOK, card)
		case http.MethodPut:
			t.handleUpdateCard(ctx, w, cred, card, params)
		case http.MethodDelete:
			t.handleDeleteCard(ctx, w, cred, card)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	// /1/cards/{id}/...
	switch segs[1] {
	case "checklists":
		if len(segs) != 2 {
			writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
			return
		}
		switch r.Method {
		case http.MethodGet:
			cls := t.listCardChecklists(ctx, card.ID)
			saasutil.WriteJSON(w, http.StatusOK, cls)
		case http.MethodPost:
			t.handleCreateCardChecklist(ctx, w, cred, card, params)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}

	case "checkItem":
		if len(segs) != 3 {
			writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
			return
		}
		if r.Method != http.MethodPut {
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
			return
		}
		t.handleUpdateCardCheckItem(ctx, w, cred, card, segs[2], params)

	case "actions":
		if len(segs) == 2 {
			if r.Method != http.MethodGet {
				writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
				return
			}
			filter := strings.TrimSpace(r.URL.Query().Get("filter"))
			limit := saasutil.IntQuery(r, "limit", 50, 1000)
			actions := t.listActions(ctx, card.ID, "", filter, limit)
			saasutil.WriteJSON(w, http.StatusOK, actions)
			return
		}
		if len(segs) == 3 && segs[2] == "comments" {
			if r.Method != http.MethodPost {
				writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
				return
			}
			t.handleAddCardComment(ctx, w, cred, card, params)
			return
		}
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")

	case "idLabels":
		if len(segs) == 2 && r.Method == http.MethodPost {
			t.handleAddCardLabel(ctx, w, cred, card, params)
			return
		}
		if len(segs) == 3 && r.Method == http.MethodDelete {
			t.handleRemoveCardLabel(ctx, w, card, segs[2])
			return
		}
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")

	case "idMembers":
		if len(segs) == 2 && r.Method == http.MethodPost {
			val := saasutil.StringParam(params, "value")
			if val == "" {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for value", "ERROR")
				return
			}
			if !slices.Contains(card.IDMembers, val) {
				card.IDMembers = append(card.IDMembers, val)
				card.DateLastActivity = store.NowUTC()
				_ = t.repo.Put(ctx, kindCard, card.ID, card)
			}
			saasutil.WriteJSON(w, http.StatusOK, card.IDMembers)
			return
		}
		if len(segs) == 3 && r.Method == http.MethodDelete {
			card.IDMembers = removeString(card.IDMembers, segs[2])
			card.DateLastActivity = store.NowUTC()
			_ = t.repo.Put(ctx, kindCard, card.ID, card)
			saasutil.WriteJSON(w, http.StatusOK, card.IDMembers)
			return
		}
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")

	default:
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
	}
}

func (t *Twin) handleCreateCard(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, params map[string]any) {
	listID := saasutil.StringParam(params, "idList")
	if listID == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for idList", "ERROR")
		return
	}
	lst, err := t.getList(ctx, listID)
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "list not found", "NOT_FOUND")
		return
	}

	existing := t.listListCardsRaw(ctx, lst.ID)
	positions := make([]float64, 0, len(existing))
	for _, c := range existing {
		positions = append(positions, c.Pos)
	}
	pos, validPos := resolvePosition(params, "pos", positions, "bottom")
	if !validPos {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
		return
	}

	var due *string
	if rawDue, ok := params["due"]; ok && rawDue != nil {
		s := strings.TrimSpace(fmt.Sprint(rawDue))
		if s != "" && !strings.EqualFold(s, "null") {
			due = &s
		}
	}
	dueComplete := false
	if v, ok, valid := parseBoolParam(params, "dueComplete"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for dueComplete", "ERROR")
			return
		}
		dueComplete = v
	}

	idMembers := parseStringSliceParam(params, "idMembers")
	idLabels := parseStringSliceParam(params, "idLabels")

	idShort := 1
	if sb, err := t.getStoredBoard(ctx, lst.IDBoard); err == nil {
		sb.NextCardShortID++
		idShort = sb.NextCardShortID
		sb.Board.DateLastActivity = store.NowUTC()
		_ = t.repo.Put(ctx, kindBoard, sb.Board.ID, sb)
	}

	now := store.NowUTC()
	cardID := newTrelloID()
	shortLink := shortLinkFromID(cardID)
	name := saasutil.StringParam(params, "name")
	card := Card{
		ID:               cardID,
		Name:             name,
		Desc:             saasutil.StringParam(params, "desc"),
		Closed:           false,
		IDBoard:          lst.IDBoard,
		IDList:           lst.ID,
		IDShort:          idShort,
		Pos:              pos,
		Due:              due,
		DueComplete:      dueComplete,
		IDMembers:        idMembers,
		IDLabels:         idLabels,
		IDChecklists:     []string{},
		ShortLink:        shortLink,
		URL:              t.cardURL(shortLink, idShort, name),
		ShortURL:         t.cardShortURL(shortLink),
		DateLastActivity: now,
	}
	if err := t.repo.Put(ctx, kindCard, card.ID, card); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}

	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "createCard", card.ID, card.IDBoard, card.IDList, map[string]any{
		"card": map[string]any{
			"id":        card.ID,
			"name":      card.Name,
			"idShort":   card.IDShort,
			"shortLink": card.ShortLink,
		},
		"list":  map[string]any{"id": lst.ID, "name": lst.Name},
		"board": map[string]any{"id": card.IDBoard},
	})
	t.dispatchWebhooks(ctx, []string{card.ID, card.IDList, card.IDBoard}, act)

	t.enrichCard(ctx, &card)
	saasutil.WriteJSON(w, http.StatusOK, card)
}

func (t *Twin) handleUpdateCard(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, card Card, params map[string]any) {
	old := map[string]any{}
	oldListID := card.IDList
	oldBoardID := card.IDBoard
	var listBefore, listAfter *List

	if _, ok := params["name"]; ok {
		name := saasutil.StringParam(params, "name")
		if name != card.Name {
			old["name"] = card.Name
			card.Name = name
			card.URL = t.cardURL(card.ShortLink, card.IDShort, card.Name)
		}
	}
	if _, ok := params["desc"]; ok {
		desc := saasutil.StringParam(params, "desc")
		if desc != card.Desc {
			old["desc"] = card.Desc
			card.Desc = desc
		}
	}
	if v, ok, valid := parseBoolParam(params, "closed"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for closed", "ERROR")
			return
		}
		if v != card.Closed {
			old["closed"] = card.Closed
			card.Closed = v
		}
	}
	if _, ok := params["idList"]; ok {
		newListID := saasutil.StringParam(params, "idList")
		if newListID == "" {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for idList", "ERROR")
			return
		}
		if newListID != card.IDList {
			targetList, err := t.getList(ctx, newListID)
			if err != nil {
				writeTrelloError(w, http.StatusNotFound, "list not found", "NOT_FOUND")
				return
			}
			if prev, err := t.getList(ctx, card.IDList); err == nil {
				listBefore = &prev
			}
			listAfter = &targetList
			old["idList"] = card.IDList
			card.IDList = targetList.ID
			if targetList.IDBoard != "" && targetList.IDBoard != card.IDBoard {
				old["idBoard"] = card.IDBoard
				card.IDBoard = targetList.IDBoard
				for _, cl := range t.listCardChecklists(ctx, card.ID) {
					cl.IDBoard = card.IDBoard
					_ = t.repo.Put(ctx, kindChecklist, cl.ID, cl)
				}
			}
		}
	}
	if _, ok := params["idBoard"]; ok {
		newBoardID := saasutil.StringParam(params, "idBoard")
		if newBoardID != "" && newBoardID != card.IDBoard {
			if _, err := t.findStoredBoard(ctx, newBoardID); err != nil {
				writeTrelloError(w, http.StatusNotFound, "board not found", "NOT_FOUND")
				return
			}
			old["idBoard"] = card.IDBoard
			card.IDBoard = newBoardID
		}
	}
	if _, ok := params["pos"]; ok {
		existing := t.listListCardsRaw(ctx, card.IDList)
		positions := make([]float64, 0, len(existing))
		for _, c := range existing {
			if c.ID != card.ID {
				positions = append(positions, c.Pos)
			}
		}
		pos, valid := resolvePosition(params, "pos", positions, "bottom")
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
			return
		}
		old["pos"] = card.Pos
		card.Pos = pos
	}
	if rawDue, ok := params["due"]; ok {
		old["due"] = card.Due
		if rawDue == nil {
			card.Due = nil
		} else {
			s := strings.TrimSpace(fmt.Sprint(rawDue))
			if s == "" || strings.EqualFold(s, "null") {
				card.Due = nil
			} else {
				card.Due = &s
			}
		}
	}
	if v, ok, valid := parseBoolParam(params, "dueComplete"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for dueComplete", "ERROR")
			return
		}
		if v != card.DueComplete {
			old["dueComplete"] = card.DueComplete
			card.DueComplete = v
		}
	}
	if _, ok := params["idMembers"]; ok {
		old["idMembers"] = card.IDMembers
		card.IDMembers = parseStringSliceParam(params, "idMembers")
	}
	if _, ok := params["idLabels"]; ok {
		old["idLabels"] = card.IDLabels
		card.IDLabels = parseStringSliceParam(params, "idLabels")
	}

	card.DateLastActivity = store.NowUTC()
	if err := t.repo.Put(ctx, kindCard, card.ID, card); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}
	t.touchBoardActivity(ctx, card.IDBoard)

	actData := map[string]any{
		"card": map[string]any{
			"id":        card.ID,
			"name":      card.Name,
			"idShort":   card.IDShort,
			"shortLink": card.ShortLink,
			"closed":    card.Closed,
			"idList":    card.IDList,
		},
		"board": map[string]any{"id": card.IDBoard},
		"old":   old,
	}
	if listBefore != nil && listAfter != nil {
		actData["listBefore"] = map[string]any{"id": listBefore.ID, "name": listBefore.Name}
		actData["listAfter"] = map[string]any{"id": listAfter.ID, "name": listAfter.Name}
	}
	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "updateCard", card.ID, card.IDBoard, card.IDList, actData)
	modelIDs := []string{card.ID, card.IDList, card.IDBoard}
	if oldListID != card.IDList {
		modelIDs = append(modelIDs, oldListID)
	}
	if oldBoardID != card.IDBoard {
		modelIDs = append(modelIDs, oldBoardID)
	}
	t.dispatchWebhooks(ctx, modelIDs, act)

	t.enrichCard(ctx, &card)
	saasutil.WriteJSON(w, http.StatusOK, card)
}

func (t *Twin) handleDeleteCard(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, card Card) {
	_, _ = t.repo.Delete(ctx, kindCard, card.ID)
	for _, cl := range t.listCardChecklists(ctx, card.ID) {
		_, _ = t.repo.Delete(ctx, kindChecklist, cl.ID)
	}
	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "deleteCard", "", card.IDBoard, card.IDList, map[string]any{
		"card": map[string]any{
			"id":        card.ID,
			"idShort":   card.IDShort,
			"shortLink": card.ShortLink,
		},
		"list":  map[string]any{"id": card.IDList},
		"board": map[string]any{"id": card.IDBoard},
	})
	t.dispatchWebhooks(ctx, []string{card.ID, card.IDList, card.IDBoard}, act)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"limits": map[string]any{}})
}

func (t *Twin) handleCreateCardChecklist(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, card Card, params map[string]any) {
	name := saasutil.StringParam(params, "name")
	if name == "" {
		name = "Checklist"
	}
	existing := t.listCardChecklists(ctx, card.ID)
	positions := make([]float64, 0, len(existing))
	for _, cl := range existing {
		positions = append(positions, cl.Pos)
	}
	pos, validPos := resolvePosition(params, "pos", positions, "bottom")
	if !validPos {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
		return
	}

	clID := newTrelloID()
	items := []CheckItem{}
	if rawItems, ok := params["checkItems"]; ok && rawItems != nil {
		if b, err := json.Marshal(rawItems); err == nil {
			var parsed []struct {
				ID    string  `json:"id"`
				Name  string  `json:"name"`
				State string  `json:"state"`
				Pos   float64 `json:"pos"`
			}
			if json.Unmarshal(b, &parsed) == nil {
				for i, pi := range parsed {
					state := pi.State
					if state != "complete" {
						state = "incomplete"
					}
					ciPos := pi.Pos
					if ciPos == 0 {
						ciPos = float64(i+1) * posStep
					}
					items = append(items, CheckItem{
						ID:          firstNonEmpty(pi.ID, newTrelloID()),
						Name:        pi.Name,
						State:       state,
						IDChecklist: clID,
						Pos:         ciPos,
					})
				}
			}
		}
	}

	cl := Checklist{
		ID:         clID,
		Name:       name,
		IDBoard:    card.IDBoard,
		IDCard:     card.ID,
		Pos:        pos,
		CheckItems: items,
	}
	if err := t.repo.Put(ctx, kindChecklist, cl.ID, cl); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}
	card.DateLastActivity = store.NowUTC()
	_ = t.repo.Put(ctx, kindCard, card.ID, card)

	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "addChecklistToCard", card.ID, card.IDBoard, card.IDList, map[string]any{
		"checklist": map[string]any{"id": cl.ID, "name": cl.Name},
		"card":      map[string]any{"id": card.ID, "name": card.Name, "idShort": card.IDShort, "shortLink": card.ShortLink},
		"board":     map[string]any{"id": card.IDBoard},
	})
	t.dispatchWebhooks(ctx, []string{card.ID, card.IDList, card.IDBoard}, act)

	saasutil.WriteJSON(w, http.StatusOK, cl)
}

func (t *Twin) handleUpdateCardCheckItem(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, card Card, checkItemID string, params map[string]any) {
	cls := t.listCardChecklists(ctx, card.ID)
	for _, cl := range cls {
		for idx := range cl.CheckItems {
			if cl.CheckItems[idx].ID != checkItemID {
				continue
			}
			item := &cl.CheckItems[idx]
			if _, ok := params["state"]; ok {
				state := strings.ToLower(saasutil.StringParam(params, "state"))
				if state != "complete" && state != "incomplete" {
					writeTrelloError(w, http.StatusBadRequest, "invalid value for state", "ERROR")
					return
				}
				item.State = state
			}
			if _, ok := params["name"]; ok {
				name := saasutil.StringParam(params, "name")
				if name == "" {
					writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
					return
				}
				item.Name = name
			}
			if _, ok := params["pos"]; ok {
				positions := make([]float64, 0, len(cl.CheckItems))
				for _, ci := range cl.CheckItems {
					if ci.ID != item.ID {
						positions = append(positions, ci.Pos)
					}
				}
				pos, valid := resolvePosition(params, "pos", positions, "bottom")
				if !valid {
					writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
					return
				}
				item.Pos = pos
			}
			updated := *item
			sort.Slice(cl.CheckItems, func(i, j int) bool { return cl.CheckItems[i].Pos < cl.CheckItems[j].Pos })
			if err := t.repo.Put(ctx, kindChecklist, cl.ID, cl); err != nil {
				writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
				return
			}
			card.DateLastActivity = store.NowUTC()
			_ = t.repo.Put(ctx, kindCard, card.ID, card)

			creator := t.resolveMemberForCred(ctx, cred)
			act := t.recordAction(ctx, creator, "updateCheckItemStateOnCard", card.ID, card.IDBoard, card.IDList, map[string]any{
				"checkItem": map[string]any{"id": updated.ID, "name": updated.Name, "state": updated.State},
				"checklist": map[string]any{"id": cl.ID, "name": cl.Name},
				"card":      map[string]any{"id": card.ID, "name": card.Name, "idShort": card.IDShort, "shortLink": card.ShortLink},
				"board":     map[string]any{"id": card.IDBoard},
			})
			t.dispatchWebhooks(ctx, []string{card.ID, card.IDList, card.IDBoard}, act)

			saasutil.WriteJSON(w, http.StatusOK, updated)
			return
		}
	}
	writeTrelloError(w, http.StatusNotFound, "checkItem not found", "NOT_FOUND")
}

func (t *Twin) handleAddCardComment(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, card Card, params map[string]any) {
	text := saasutil.StringParam(params, "text")
	if text == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for text", "ERROR")
		return
	}
	creator := t.resolveMemberForCred(ctx, cred)
	act := t.recordAction(ctx, creator, "commentCard", card.ID, card.IDBoard, card.IDList, map[string]any{
		"text": text,
		"card": map[string]any{
			"id":        card.ID,
			"name":      card.Name,
			"idShort":   card.IDShort,
			"shortLink": card.ShortLink,
		},
		"list":  map[string]any{"id": card.IDList},
		"board": map[string]any{"id": card.IDBoard},
	})
	card.DateLastActivity = act.Date
	_ = t.repo.Put(ctx, kindCard, card.ID, card)
	t.touchBoardActivity(ctx, card.IDBoard)
	t.dispatchWebhooks(ctx, []string{card.ID, card.IDList, card.IDBoard}, act)

	saasutil.WriteJSON(w, http.StatusOK, act)
}

func (t *Twin) handleAddCardLabel(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, card Card, params map[string]any) {
	labelID := firstNonEmpty(saasutil.StringParam(params, "value"), saasutil.StringParam(params, "idLabel"))
	if labelID == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for value", "ERROR")
		return
	}
	lbl, err := t.getLabel(ctx, labelID)
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "label not found", "NOT_FOUND")
		return
	}
	if !slices.Contains(card.IDLabels, lbl.ID) {
		card.IDLabels = append(card.IDLabels, lbl.ID)
		card.DateLastActivity = store.NowUTC()
		if err := t.repo.Put(ctx, kindCard, card.ID, card); err != nil {
			writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
			return
		}
		creator := t.resolveMemberForCred(ctx, cred)
		act := t.recordAction(ctx, creator, "addLabelToCard", card.ID, card.IDBoard, card.IDList, map[string]any{
			"label": map[string]any{"id": lbl.ID, "name": lbl.Name, "color": lbl.Color},
			"card":  map[string]any{"id": card.ID, "name": card.Name, "idShort": card.IDShort, "shortLink": card.ShortLink},
			"board": map[string]any{"id": card.IDBoard},
		})
		t.dispatchWebhooks(ctx, []string{card.ID, card.IDList, card.IDBoard}, act)
	}
	saasutil.WriteJSON(w, http.StatusOK, nonNilSlice(card.IDLabels))
}

func (t *Twin) handleRemoveCardLabel(ctx context.Context, w http.ResponseWriter, card Card, labelID string) {
	card.IDLabels = removeString(card.IDLabels, labelID)
	card.DateLastActivity = store.NowUTC()
	_ = t.repo.Put(ctx, kindCard, card.ID, card)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{"_value": nil})
}

// ---------- Checklists Routes ----------

func (t *Twin) routeChecklists(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(segs) == 0 {
		writeTrelloError(w, http.StatusNotFound, "checklist not found", "NOT_FOUND")
		return
	}

	cl, err := t.getChecklist(ctx, segs[0])
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "checklist not found", "NOT_FOUND")
		return
	}

	// /1/checklists/{id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			saasutil.WriteJSON(w, http.StatusOK, cl)
		case http.MethodPut:
			if _, ok := params["name"]; ok {
				name := saasutil.StringParam(params, "name")
				if name == "" {
					writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
					return
				}
				cl.Name = name
			}
			_ = t.repo.Put(ctx, kindChecklist, cl.ID, cl)
			saasutil.WriteJSON(w, http.StatusOK, cl)
		case http.MethodDelete:
			_, _ = t.repo.Delete(ctx, kindChecklist, cl.ID)
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"limits": map[string]any{}})
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	// /1/checklists/{id}/checkItems[/{idCheckItem}]
	if segs[1] == "checkItems" {
		if len(segs) == 2 && r.Method == http.MethodPost {
			name := saasutil.StringParam(params, "name")
			if name == "" {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
				return
			}
			state := "incomplete"
			if checked, ok, valid := parseBoolParam(params, "checked"); ok {
				if !valid {
					writeTrelloError(w, http.StatusBadRequest, "invalid value for checked", "ERROR")
					return
				}
				if checked {
					state = "complete"
				}
			}
			positions := make([]float64, 0, len(cl.CheckItems))
			for _, ci := range cl.CheckItems {
				positions = append(positions, ci.Pos)
			}
			pos, validPos := resolvePosition(params, "pos", positions, "bottom")
			if !validPos {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for pos", "ERROR")
				return
			}
			item := CheckItem{
				ID:          newTrelloID(),
				Name:        name,
				State:       state,
				IDChecklist: cl.ID,
				Pos:         pos,
			}
			cl.CheckItems = append(cl.CheckItems, item)
			sort.Slice(cl.CheckItems, func(i, j int) bool { return cl.CheckItems[i].Pos < cl.CheckItems[j].Pos })
			if err := t.repo.Put(ctx, kindChecklist, cl.ID, cl); err != nil {
				writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
				return
			}
			creator := t.resolveMemberForCred(ctx, cred)
			act := t.recordAction(ctx, creator, "createCheckItem", cl.IDCard, cl.IDBoard, "", map[string]any{
				"checkItem": map[string]any{"id": item.ID, "name": item.Name, "state": item.State},
				"checklist": map[string]any{"id": cl.ID, "name": cl.Name},
				"card":      map[string]any{"id": cl.IDCard},
				"board":     map[string]any{"id": cl.IDBoard},
			})
			t.dispatchWebhooks(ctx, []string{cl.IDCard, cl.IDBoard}, act)
			saasutil.WriteJSON(w, http.StatusOK, item)
			return
		}
		if len(segs) == 3 && r.Method == http.MethodDelete {
			targetID := segs[2]
			found := false
			filtered := make([]CheckItem, 0, len(cl.CheckItems))
			for _, ci := range cl.CheckItems {
				if ci.ID == targetID {
					found = true
					continue
				}
				filtered = append(filtered, ci)
			}
			if !found {
				writeTrelloError(w, http.StatusNotFound, "checkItem not found", "NOT_FOUND")
				return
			}
			cl.CheckItems = filtered
			_ = t.repo.Put(ctx, kindChecklist, cl.ID, cl)
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"limits": map[string]any{}})
			return
		}
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
}

// ---------- Labels Routes ----------

func (t *Twin) routeLabels(w http.ResponseWriter, r *http.Request, _ saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(segs) == 0 {
		if r.Method == http.MethodPost {
			boardID := saasutil.StringParam(params, "idBoard")
			if boardID == "" {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for idBoard", "ERROR")
				return
			}
			sb, err := t.findStoredBoard(ctx, boardID)
			if err != nil {
				writeTrelloError(w, http.StatusNotFound, "board not found", "NOT_FOUND")
				return
			}
			t.handleCreateLabel(ctx, w, sb.Board.ID, params)
			return
		}
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	lbl, err := t.getLabel(ctx, segs[0])
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "label not found", "NOT_FOUND")
		return
	}
	if len(segs) != 1 {
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
		return
	}
	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, lbl)
	case http.MethodPut:
		if _, ok := params["name"]; ok {
			lbl.Name = saasutil.StringParam(params, "name")
		}
		if _, ok := params["color"]; ok {
			lbl.Color = saasutil.StringParam(params, "color")
		}
		_ = t.repo.Put(ctx, kindLabel, lbl.ID, lbl)
		saasutil.WriteJSON(w, http.StatusOK, lbl)
	case http.MethodDelete:
		_, _ = t.repo.Delete(ctx, kindLabel, lbl.ID)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"limits": map[string]any{}})
	default:
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
	}
}

func (t *Twin) handleCreateLabel(ctx context.Context, w http.ResponseWriter, boardID string, params map[string]any) {
	name := saasutil.StringParam(params, "name")
	color := saasutil.StringParam(params, "color")
	if name == "" && color == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for name", "ERROR")
		return
	}
	lbl := Label{
		ID:      newTrelloID(),
		IDBoard: boardID,
		Name:    name,
		Color:   color,
	}
	if err := t.repo.Put(ctx, kindLabel, lbl.ID, lbl); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, lbl)
}

// ---------- Search Route ----------

func (t *Twin) routeSearch(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 0 {
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
		return
	}
	if r.Method != http.MethodGet {
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		return
	}

	rawQuery := strings.TrimSpace(r.URL.Query().Get("query"))
	if rawQuery == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for query", "ERROR")
		return
	}

	modelTypesRaw := strings.TrimSpace(r.URL.Query().Get("modelTypes"))
	wantBoards, wantCards := true, true
	var modelTypes []string
	if modelTypesRaw == "" || strings.EqualFold(modelTypesRaw, "all") {
		modelTypes = []string{"actions", "boards", "cards", "members", "organizations"}
	} else {
		wantBoards, wantCards = false, false
		for _, part := range strings.Split(modelTypesRaw, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			modelTypes = append(modelTypes, p)
			if p == "boards" {
				wantBoards = true
			}
			if p == "cards" {
				wantCards = true
			}
		}
	}

	boardsLimit := saasutil.IntQuery(r, "boards_limit", 10, 1000)
	cardsLimit := saasutil.IntQuery(r, "cards_limit", 10, 1000)

	// Parse Trello search operators (is:open, is:archived, board:<x>, list:<x>, label:<x>) and text terms.
	var terms []string
	var modifiers []map[string]any
	filterOpen := false
	filterArchived := false
	filterBoard := ""
	filterList := ""
	filterLabel := ""

	for _, tok := range strings.Fields(rawQuery) {
		lower := strings.ToLower(tok)
		switch {
		case lower == "is:open":
			filterOpen = true
			modifiers = append(modifiers, map[string]any{"type": "isOpen"})
		case lower == "is:archived":
			filterArchived = true
			modifiers = append(modifiers, map[string]any{"type": "isArchived"})
		case strings.HasPrefix(lower, "board:"):
			filterBoard = strings.TrimSpace(tok[len("board:"):])
			modifiers = append(modifiers, map[string]any{"type": "board", "value": filterBoard})
		case strings.HasPrefix(lower, "list:"):
			filterList = strings.TrimSpace(tok[len("list:"):])
			modifiers = append(modifiers, map[string]any{"type": "list", "value": filterList})
		case strings.HasPrefix(lower, "label:"):
			filterLabel = strings.TrimSpace(tok[len("label:"):])
			modifiers = append(modifiers, map[string]any{"type": "label", "value": filterLabel})
		default:
			terms = append(terms, lower)
		}
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	sbs := t.listStoredBoards(ctx)
	boardsByID := make(map[string]Board, len(sbs))
	for _, sb := range sbs {
		boardsByID[sb.Board.ID] = sb.Board
	}
	listsByID := make(map[string]List)
	if recs, err := t.repo.List(ctx, kindList); err == nil {
		for _, rec := range recs {
			var l List
			if json.Unmarshal(rec.Payload, &l) == nil {
				listsByID[l.ID] = l
			}
		}
	}

	matchedBoards := make([]Board, 0)
	if wantBoards {
		for _, sb := range sbs {
			b := sb.Board
			if filterOpen && b.Closed {
				continue
			}
			if filterArchived && !b.Closed {
				continue
			}
			if filterBoard != "" && !matchesBoardRef(b, filterBoard) {
				continue
			}
			if !matchesAllTerms(terms, b.Name+" "+b.Desc) {
				continue
			}
			matchedBoards = append(matchedBoards, b)
			if len(matchedBoards) >= boardsLimit {
				break
			}
		}
	}

	matchedCards := make([]Card, 0)
	if wantCards {
		if recs, err := t.repo.List(ctx, kindCard); err == nil {
			for _, rec := range recs {
				var c Card
				if json.Unmarshal(rec.Payload, &c) != nil {
					continue
				}
				if filterOpen && c.Closed {
					continue
				}
				if filterArchived && !c.Closed {
					continue
				}
				if filterBoard != "" {
					if b, ok := boardsByID[c.IDBoard]; !ok || !matchesBoardRef(b, filterBoard) {
						continue
					}
				}
				if filterList != "" {
					if l, ok := listsByID[c.IDList]; !ok || (!strings.EqualFold(l.ID, filterList) && !strings.Contains(strings.ToLower(l.Name), strings.ToLower(filterList))) {
						continue
					}
				}
				t.enrichCard(ctx, &c)
				if filterLabel != "" {
					lblHit := false
					fl := strings.ToLower(filterLabel)
					for _, lbl := range c.Labels {
						if strings.Contains(strings.ToLower(lbl.Name), fl) || strings.EqualFold(lbl.Color, fl) || lbl.ID == filterLabel {
							lblHit = true
							break
						}
					}
					if !lblHit {
						continue
					}
				}
				if !matchesAllTerms(terms, c.Name+" "+c.Desc) {
					continue
				}
				matchedCards = append(matchedCards, c)
				if len(matchedCards) >= cardsLimit {
					break
				}
			}
		}
	}

	termObjs := make([]map[string]string, 0, len(terms))
	for _, term := range terms {
		termObjs = append(termObjs, map[string]string{"text": term})
	}
	if modifiers == nil {
		modifiers = []map[string]any{}
	}

	resp := map[string]any{
		"options": map[string]any{
			"terms":      termObjs,
			"modifiers":  modifiers,
			"modelTypes": modelTypes,
			"partial":    true,
		},
		"boards": matchedBoards,
		"cards":  matchedCards,
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

// ---------- Webhooks Routes ----------

func (t *Twin) routeWebhooks(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// /1/webhooks
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			hooks := t.listStoredWebhooks(ctx)
			out := make([]Webhook, 0, len(hooks))
			for _, sh := range hooks {
				out = append(out, sh.Webhook)
			}
			saasutil.WriteJSON(w, http.StatusOK, out)
		case http.MethodPost:
			t.handleCreateWebhook(ctx, w, cred, params)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	// /1/webhooks/{id}
	if len(segs) != 1 {
		writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
		return
	}
	sh, err := t.getStoredWebhook(ctx, segs[0])
	if err != nil {
		writeTrelloError(w, http.StatusNotFound, "The requested resource was not found.", "NOT_FOUND")
		return
	}

	switch r.Method {
	case http.MethodGet:
		saasutil.WriteJSON(w, http.StatusOK, sh.Webhook)
	case http.MethodPut:
		if _, ok := params["description"]; ok {
			sh.Webhook.Description = saasutil.StringParam(params, "description")
		}
		if _, ok := params["callbackURL"]; ok {
			cb := saasutil.StringParam(params, "callbackURL")
			if !isValidCallbackURL(cb) {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for callbackURL", "ERROR")
				return
			}
			sh.Webhook.CallbackURL = cb
		}
		if _, ok := params["idModel"]; ok {
			mid := saasutil.StringParam(params, "idModel")
			if !t.modelExists(ctx, mid) {
				writeTrelloError(w, http.StatusBadRequest, "The idModel does not exist", "ERROR")
				return
			}
			sh.Webhook.IDModel = mid
		}
		if v, ok, valid := parseBoolParam(params, "active"); ok {
			if !valid {
				writeTrelloError(w, http.StatusBadRequest, "invalid value for active", "ERROR")
				return
			}
			sh.Webhook.Active = v
		}
		if err := t.repo.Put(ctx, kindWebhook, sh.Webhook.ID, sh); err != nil {
			writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, sh.Webhook)
	case http.MethodDelete:
		_, _ = t.repo.Delete(ctx, kindWebhook, sh.Webhook.ID)
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{"_value": nil})
	default:
		writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
	}
}

func (t *Twin) handleCreateWebhook(ctx context.Context, w http.ResponseWriter, cred saasutil.Credential, params map[string]any) {
	callbackURL := saasutil.StringParam(params, "callbackURL")
	if !isValidCallbackURL(callbackURL) {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for callbackURL", "ERROR")
		return
	}
	idModel := saasutil.StringParam(params, "idModel")
	if idModel == "" {
		writeTrelloError(w, http.StatusBadRequest, "invalid value for idModel", "ERROR")
		return
	}
	if !t.modelExists(ctx, idModel) {
		writeTrelloError(w, http.StatusBadRequest, "The idModel does not exist", "ERROR")
		return
	}

	active := true
	if v, ok, valid := parseBoolParam(params, "active"); ok {
		if !valid {
			writeTrelloError(w, http.StatusBadRequest, "invalid value for active", "ERROR")
			return
		}
		active = v
	}

	secret := saasutil.StringParam(params, "secret")
	if secret == "" {
		secret = secretForCredential(cred)
	}

	sh := storedWebhook{
		Webhook: Webhook{
			ID:          newTrelloID(),
			Description: saasutil.StringParam(params, "description"),
			IDModel:     idModel,
			CallbackURL: callbackURL,
			Active:      active,
		},
		APIKey: cred.Key,
		Token:  cred.Token,
		Secret: secret,
	}
	if err := t.repo.Put(ctx, kindWebhook, sh.Webhook.ID, sh); err != nil {
		writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, sh.Webhook)
}

// ---------- Tokens Routes ----------

func (t *Twin) routeTokens(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string, params map[string]any) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(segs) == 0 {
		writeTrelloError(w, http.StatusNotFound, "token not found", "NOT_FOUND")
		return
	}
	tokVal := segs[0]

	// /1/tokens/{token}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			c, ok := t.auth.ValidateToken(ctx, tokVal, saasutil.AuthKindKeyToken, saasutil.AuthKindAPIKey)
			if !ok {
				writeTrelloError(w, http.StatusNotFound, "token not found", "NOT_FOUND")
				return
			}
			member := t.resolveMemberForCred(ctx, c)
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"id":          c.ID,
				"identifier":  c.Key,
				"idMember":    member.ID,
				"dateCreated": c.CreatedAt,
				"dateExpires": c.ExpiresAt,
				"permissions": []map[string]any{
					{"idModel": "*", "modelType": "Board", "read": true, "write": true},
					{"idModel": "*", "modelType": "Organization", "read": true, "write": true},
					{"idModel": member.ID, "modelType": "Member", "read": true, "write": true},
				},
			})
		case http.MethodDelete:
			revoked, err := t.auth.RevokeByToken(ctx, tokVal)
			if err != nil {
				writeTrelloError(w, http.StatusInternalServerError, err.Error(), "ERROR")
				return
			}
			if !revoked {
				writeTrelloError(w, http.StatusNotFound, "token not found", "NOT_FOUND")
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"_value": nil})
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	// /1/tokens/{token}/webhooks
	if len(segs) == 2 && segs[1] == "webhooks" {
		switch r.Method {
		case http.MethodGet:
			hooks := t.listStoredWebhooks(ctx)
			out := make([]Webhook, 0)
			for _, sh := range hooks {
				if sh.Token == "" || sh.Token == tokVal {
					out = append(out, sh.Webhook)
				}
			}
			saasutil.WriteJSON(w, http.StatusOK, out)
		case http.MethodPost:
			t.handleCreateWebhook(ctx, w, cred, params)
		default:
			writeTrelloError(w, http.StatusMethodNotAllowed, "method not allowed", "METHOD_NOT_ALLOWED")
		}
		return
	}

	writeTrelloError(w, http.StatusNotFound, "route not found", "NOT_FOUND")
}

// ---------- Persistence & Domain Helpers ----------

func (t *Twin) defaultMember() Member {
	return Member{
		ID:         DefaultMemberID,
		Username:   DefaultMemberUsername,
		FullName:   DefaultMemberFullName,
		Initials:   DefaultMemberInitials,
		Email:      DefaultMemberEmail,
		URL:        fmt.Sprintf("https://trello.%s/%s", t.tld, DefaultMemberUsername),
		MemberType: "normal",
		IDBoards:   []string{},
		Confirmed:  true,
	}
}

func (t *Twin) listMembers(ctx context.Context) []Member {
	recs, err := t.repo.List(ctx, kindMember)
	out := make([]Member, 0, len(recs)+1)
	hasDefault := false
	if err == nil {
		for _, rec := range recs {
			var m Member
			if json.Unmarshal(rec.Payload, &m) == nil {
				if m.ID == DefaultMemberID || strings.EqualFold(m.Username, DefaultMemberUsername) {
					hasDefault = true
				}
				out = append(out, m)
			}
		}
	}
	if !hasDefault {
		out = append([]Member{t.defaultMember()}, out...)
	}
	return out
}

func (t *Twin) resolveMemberForCred(ctx context.Context, cred saasutil.Credential) Member {
	members := t.listMembers(ctx)
	if cred.Metadata != nil {
		if mid := cred.Metadata["member_id"]; mid != "" {
			for _, m := range members {
				if m.ID == mid {
					return m
				}
			}
		}
	}
	if cred.Owner != "" {
		for _, m := range members {
			if m.ID == cred.Owner || strings.EqualFold(m.Username, cred.Owner) {
				return m
			}
		}
	}
	if cred.Email != "" {
		for _, m := range members {
			if strings.EqualFold(m.Email, cred.Email) {
				return m
			}
		}
	}
	return t.defaultMember()
}

func (t *Twin) resolveMemberByIDOrDefault(ctx context.Context, idOrUsername string) Member {
	if idOrUsername != "" {
		for _, m := range t.listMembers(ctx) {
			if m.ID == idOrUsername || strings.EqualFold(m.Username, idOrUsername) {
				return m
			}
		}
	}
	return t.defaultMember()
}

func (t *Twin) resolveMemberParam(ctx context.Context, idOrUsername string, cred saasutil.Credential) (Member, error) {
	if strings.EqualFold(idOrUsername, "me") {
		return t.resolveMemberForCred(ctx, cred), nil
	}
	for _, m := range t.listMembers(ctx) {
		if m.ID == idOrUsername || strings.EqualFold(m.Username, idOrUsername) {
			return m, nil
		}
	}
	return Member{}, store.ErrNotFound
}

func (t *Twin) listStoredBoards(ctx context.Context) []storedBoard {
	recs, err := t.repo.List(ctx, kindBoard)
	if err != nil {
		return []storedBoard{}
	}
	out := make([]storedBoard, 0, len(recs))
	for _, rec := range recs {
		var sb storedBoard
		if json.Unmarshal(rec.Payload, &sb) == nil {
			out = append(out, sb)
		}
	}
	return out
}

func (t *Twin) getStoredBoard(ctx context.Context, id string) (storedBoard, error) {
	var sb storedBoard
	if err := t.repo.Get(ctx, kindBoard, id, &sb); err != nil {
		return storedBoard{}, err
	}
	return sb, nil
}

func (t *Twin) findStoredBoard(ctx context.Context, idOrShortLink string) (storedBoard, error) {
	if sb, err := t.getStoredBoard(ctx, idOrShortLink); err == nil {
		return sb, nil
	}
	for _, sb := range t.listStoredBoards(ctx) {
		if sb.Board.ShortLink == idOrShortLink {
			return sb, nil
		}
	}
	return storedBoard{}, store.ErrNotFound
}

func (t *Twin) memberBoardIDs(ctx context.Context, memberID string) []string {
	ids := make([]string, 0)
	for _, sb := range t.listStoredBoards(ctx) {
		if len(sb.IDMembers) == 0 || slices.Contains(sb.IDMembers, memberID) {
			ids = append(ids, sb.Board.ID)
		}
	}
	return ids
}

func (t *Twin) listMemberBoards(ctx context.Context, memberID, filter string) []Board {
	out := make([]Board, 0)
	for _, sb := range t.listStoredBoards(ctx) {
		if len(sb.IDMembers) > 0 && !slices.Contains(sb.IDMembers, memberID) {
			continue
		}
		if matchesOpenClosedFilter(sb.Board.Closed, filter) {
			out = append(out, sb.Board)
		}
	}
	return out
}

func (t *Twin) touchBoardActivity(ctx context.Context, boardID string) {
	if sb, err := t.getStoredBoard(ctx, boardID); err == nil {
		sb.Board.DateLastActivity = store.NowUTC()
		_ = t.repo.Put(ctx, kindBoard, sb.Board.ID, sb)
	}
}

func (t *Twin) getList(ctx context.Context, id string) (List, error) {
	var lst List
	if err := t.repo.Get(ctx, kindList, id, &lst); err != nil {
		return List{}, err
	}
	return lst, nil
}

func (t *Twin) listBoardLists(ctx context.Context, boardID, filter string) []List {
	recs, err := t.repo.List(ctx, kindList)
	if err != nil {
		return []List{}
	}
	out := make([]List, 0)
	for _, rec := range recs {
		var l List
		if json.Unmarshal(rec.Payload, &l) == nil && l.IDBoard == boardID {
			if matchesOpenClosedFilter(l.Closed, filter) {
				out = append(out, l)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out
}

func (t *Twin) getLabel(ctx context.Context, id string) (Label, error) {
	var lbl Label
	if err := t.repo.Get(ctx, kindLabel, id, &lbl); err != nil {
		return Label{}, err
	}
	return lbl, nil
}

func (t *Twin) listBoardLabels(ctx context.Context, boardID string) []Label {
	recs, err := t.repo.List(ctx, kindLabel)
	if err != nil {
		return []Label{}
	}
	out := make([]Label, 0)
	for _, rec := range recs {
		var lbl Label
		if json.Unmarshal(rec.Payload, &lbl) == nil && lbl.IDBoard == boardID {
			out = append(out, lbl)
		}
	}
	return out
}

func (t *Twin) getCard(ctx context.Context, id string) (Card, error) {
	var c Card
	if err := t.repo.Get(ctx, kindCard, id, &c); err != nil {
		return Card{}, err
	}
	return c, nil
}

func (t *Twin) findCard(ctx context.Context, idOrShortLink string) (Card, error) {
	if c, err := t.getCard(ctx, idOrShortLink); err == nil {
		return c, nil
	}
	recs, err := t.repo.List(ctx, kindCard)
	if err == nil {
		for _, rec := range recs {
			var c Card
			if json.Unmarshal(rec.Payload, &c) == nil && c.ShortLink == idOrShortLink {
				return c, nil
			}
		}
	}
	return Card{}, store.ErrNotFound
}

func (t *Twin) listBoardCardsRaw(ctx context.Context, boardID string) []Card {
	recs, err := t.repo.List(ctx, kindCard)
	if err != nil {
		return []Card{}
	}
	out := make([]Card, 0)
	for _, rec := range recs {
		var c Card
		if json.Unmarshal(rec.Payload, &c) == nil && c.IDBoard == boardID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out
}

func (t *Twin) listBoardCards(ctx context.Context, boardID, filter string) []Card {
	raw := t.listBoardCardsRaw(ctx, boardID)
	out := make([]Card, 0, len(raw))
	for i := range raw {
		if !matchesOpenClosedFilter(raw[i].Closed, filter) {
			continue
		}
		t.enrichCard(ctx, &raw[i])
		out = append(out, raw[i])
	}
	return out
}

func (t *Twin) listListCardsRaw(ctx context.Context, listID string) []Card {
	recs, err := t.repo.List(ctx, kindCard)
	if err != nil {
		return []Card{}
	}
	out := make([]Card, 0)
	for _, rec := range recs {
		var c Card
		if json.Unmarshal(rec.Payload, &c) == nil && c.IDList == listID {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out
}

func (t *Twin) listListCards(ctx context.Context, listID, filter string) []Card {
	raw := t.listListCardsRaw(ctx, listID)
	out := make([]Card, 0, len(raw))
	for i := range raw {
		if !matchesOpenClosedFilter(raw[i].Closed, filter) {
			continue
		}
		t.enrichCard(ctx, &raw[i])
		out = append(out, raw[i])
	}
	return out
}

func (t *Twin) getChecklist(ctx context.Context, id string) (Checklist, error) {
	var cl Checklist
	if err := t.repo.Get(ctx, kindChecklist, id, &cl); err != nil {
		return Checklist{}, err
	}
	if cl.CheckItems == nil {
		cl.CheckItems = []CheckItem{}
	}
	return cl, nil
}

func (t *Twin) listCardChecklists(ctx context.Context, cardID string) []Checklist {
	recs, err := t.repo.List(ctx, kindChecklist)
	if err != nil {
		return []Checklist{}
	}
	out := make([]Checklist, 0)
	for _, rec := range recs {
		var cl Checklist
		if json.Unmarshal(rec.Payload, &cl) == nil && cl.IDCard == cardID {
			if cl.CheckItems == nil {
				cl.CheckItems = []CheckItem{}
			}
			out = append(out, cl)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out
}

func (t *Twin) enrichCard(ctx context.Context, card *Card) {
	card.IDMembers = nonNilSlice(card.IDMembers)
	card.IDLabels = nonNilSlice(card.IDLabels)

	labels := make([]Label, 0, len(card.IDLabels))
	for _, lid := range card.IDLabels {
		if lbl, err := t.getLabel(ctx, lid); err == nil {
			labels = append(labels, lbl)
		}
	}
	card.Labels = labels

	cls := t.listCardChecklists(ctx, card.ID)
	clIDs := make([]string, 0, len(cls))
	totalItems := 0
	checkedItems := 0
	for _, cl := range cls {
		clIDs = append(clIDs, cl.ID)
		for _, ci := range cl.CheckItems {
			totalItems++
			if ci.State == "complete" {
				checkedItems++
			}
		}
	}
	card.IDChecklists = clIDs

	comments := 0
	if recs, err := t.repo.List(ctx, kindAction); err == nil {
		for _, rec := range recs {
			var sa storedAction
			if json.Unmarshal(rec.Payload, &sa) == nil && sa.CardID == card.ID && sa.Action.Type == "commentCard" {
				comments++
			}
		}
	}
	card.Badges = CardBadges{
		Comments:          comments,
		CheckItems:        totalItems,
		CheckItemsChecked: checkedItems,
		Description:       card.Desc != "",
		DueComplete:       card.DueComplete,
	}
}

func (t *Twin) recordAction(ctx context.Context, creator Member, actType, cardID, boardID, listID string, data map[string]any) Action {
	t.seq++
	act := Action{
		ID:              newTrelloID(),
		IDMemberCreator: creator.ID,
		Type:            actType,
		Date:            store.NowUTC(),
		Data:            data,
		MemberCreator:   memberToCreator(creator),
	}
	_ = t.repo.Put(ctx, kindAction, act.ID, storedAction{
		Action:  act,
		CardID:  cardID,
		BoardID: boardID,
		ListID:  listID,
		Seq:     t.seq,
	})
	return act
}

func (t *Twin) listActions(ctx context.Context, cardID, boardID, filter string, limit int) []Action {
	recs, err := t.repo.List(ctx, kindAction)
	if err != nil {
		return []Action{}
	}
	var allowedTypes map[string]bool
	if filter != "" && !strings.EqualFold(filter, "all") {
		allowedTypes = make(map[string]bool)
		for _, part := range strings.Split(filter, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				allowedTypes[p] = true
			}
		}
	}

	matched := make([]storedAction, 0)
	for _, rec := range recs {
		var sa storedAction
		if json.Unmarshal(rec.Payload, &sa) != nil {
			continue
		}
		if cardID != "" && sa.CardID != cardID {
			continue
		}
		if boardID != "" && sa.BoardID != boardID {
			continue
		}
		if allowedTypes != nil && !allowedTypes[sa.Action.Type] {
			continue
		}
		matched = append(matched, sa)
	}
	// Trello returns actions newest-first.
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Action.Date != matched[j].Action.Date {
			return matched[i].Action.Date > matched[j].Action.Date
		}
		return matched[i].Seq > matched[j].Seq
	})
	if limit > 0 && len(matched) > limit {
		matched = matched[:limit]
	}
	out := make([]Action, 0, len(matched))
	for _, sa := range matched {
		out = append(out, sa.Action)
	}
	return out
}

func (t *Twin) getStoredWebhook(ctx context.Context, id string) (storedWebhook, error) {
	var sh storedWebhook
	if err := t.repo.Get(ctx, kindWebhook, id, &sh); err != nil {
		return storedWebhook{}, err
	}
	return sh, nil
}

func (t *Twin) listStoredWebhooks(ctx context.Context) []storedWebhook {
	recs, err := t.repo.List(ctx, kindWebhook)
	if err != nil {
		return []storedWebhook{}
	}
	out := make([]storedWebhook, 0, len(recs))
	for _, rec := range recs {
		var sh storedWebhook
		if json.Unmarshal(rec.Payload, &sh) == nil {
			out = append(out, sh)
		}
	}
	return out
}

func (t *Twin) modelExists(ctx context.Context, idModel string) bool {
	if idModel == "" {
		return false
	}
	if _, err := t.findStoredBoard(ctx, idModel); err == nil {
		return true
	}
	if _, err := t.getList(ctx, idModel); err == nil {
		return true
	}
	if _, err := t.findCard(ctx, idModel); err == nil {
		return true
	}
	for _, m := range t.listMembers(ctx) {
		if m.ID == idModel {
			return true
		}
	}
	return false
}

func (t *Twin) resolveModelSnapshot(ctx context.Context, idModel string) any {
	if sb, err := t.findStoredBoard(ctx, idModel); err == nil {
		return sb.Board
	}
	if lst, err := t.getList(ctx, idModel); err == nil {
		return lst
	}
	if c, err := t.findCard(ctx, idModel); err == nil {
		t.enrichCard(ctx, &c)
		return c
	}
	for _, m := range t.listMembers(ctx) {
		if m.ID == idModel {
			m.IDBoards = t.memberBoardIDs(ctx, m.ID)
			return m
		}
	}
	return map[string]any{"id": idModel}
}

func (t *Twin) dispatchWebhooks(ctx context.Context, modelIDs []string, act Action) {
	if t.webhooks == nil || len(modelIDs) == 0 {
		return
	}
	watched := make(map[string]bool, len(modelIDs))
	for _, id := range modelIDs {
		if id != "" {
			watched[id] = true
		}
	}
	hooks := t.listStoredWebhooks(ctx)
	for _, sh := range hooks {
		if !sh.Webhook.Active || sh.Webhook.CallbackURL == "" {
			continue
		}
		if !watched[sh.Webhook.IDModel] {
			continue
		}
		payloadObj := map[string]any{
			"model":   t.resolveModelSnapshot(ctx, sh.Webhook.IDModel),
			"action":  act,
			"webhook": sh.Webhook,
		}
		payloadBytes, err := json.Marshal(payloadObj)
		if err != nil {
			continue
		}
		secret := firstNonEmpty(sh.Secret, DefaultAPISecret)
		sig := ComputeWebhookSignature(secret, payloadBytes, sh.Webhook.CallbackURL)
		headers := map[string]string{
			"X-Trello-Webhook": sig,
		}
		t.webhooks.DispatchAsync(sh.Webhook.ID, act.Type, sh.Webhook.CallbackURL, payloadBytes, headers)
	}
}

// ---------- Utility Helpers ----------

func writeTrelloError(w http.ResponseWriter, status int, message, code string) {
	saasutil.WriteJSON(w, status, map[string]any{
		"message": message,
		"error":   code,
	})
}

func newTrelloID() string {
	return saasutil.RandomID("", 12) // 24 lowercase hex chars (MongoDB ObjectId style)
}

func shortLinkFromID(id string) string {
	if len(id) >= 8 {
		return id[:8]
	}
	return saasutil.RandomID("", 4)
}

func (t *Twin) boardURL(shortLink, name string) string {
	s := slugify(name)
	if s == "" {
		return fmt.Sprintf("https://trello.%s/b/%s", t.tld, shortLink)
	}
	return fmt.Sprintf("https://trello.%s/b/%s/%s", t.tld, shortLink, s)
}

func (t *Twin) boardShortURL(shortLink string) string {
	return fmt.Sprintf("https://trello.%s/b/%s", t.tld, shortLink)
}

func (t *Twin) cardURL(shortLink string, idShort int, name string) string {
	s := slugify(name)
	if s == "" {
		return fmt.Sprintf("https://trello.%s/c/%s/%d", t.tld, shortLink, idShort)
	}
	return fmt.Sprintf("https://trello.%s/c/%s/%d-%s", t.tld, shortLink, idShort, s)
}

func (t *Twin) cardShortURL(shortLink string) string {
	return fmt.Sprintf("https://trello.%s/c/%s", t.tld, shortLink)
}

func splitSegments(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if unescaped, err := url.PathUnescape(s); err == nil {
			out = append(out, unescaped)
		} else {
			out = append(out, s)
		}
	}
	return out
}

func matchesOpenClosedFilter(closed bool, filter string) bool {
	switch strings.ToLower(strings.TrimSpace(filter)) {
	case "", "all":
		return true
	case "open", "visible":
		return !closed
	case "closed":
		return closed
	default:
		return true
	}
}

func matchesBoardRef(b Board, ref string) bool {
	r := strings.ToLower(strings.TrimSpace(ref))
	return strings.EqualFold(b.ID, r) || strings.EqualFold(b.ShortLink, r) || strings.Contains(strings.ToLower(b.Name), r)
}

func matchesAllTerms(terms []string, haystack string) bool {
	if len(terms) == 0 {
		return true
	}
	lower := strings.ToLower(haystack)
	for _, term := range terms {
		if !strings.Contains(lower, term) {
			return false
		}
	}
	return true
}

func parseBoolParam(params map[string]any, key string) (val bool, present bool, valid bool) {
	raw, ok := params[key]
	if !ok || raw == nil {
		return false, false, true
	}
	switch v := raw.(type) {
	case bool:
		return v, true, true
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		switch s {
		case "true", "1":
			return true, true, true
		case "false", "0":
			return false, true, true
		default:
			return false, true, false
		}
	case float64:
		if v == 1 {
			return true, true, true
		}
		if v == 0 {
			return false, true, true
		}
		return false, true, false
	default:
		return false, true, false
	}
}

func parseStringSliceParam(params map[string]any, key string) []string {
	raw, ok := params[key]
	if !ok || raw == nil {
		return []string{}
	}
	out := make([]string, 0)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	switch v := raw.(type) {
	case string:
		for _, part := range strings.Split(v, ",") {
			add(part)
		}
	case []string:
		for _, item := range v {
			for _, part := range strings.Split(item, ",") {
				add(part)
			}
		}
	case []any:
		for _, item := range v {
			if item != nil {
				add(fmt.Sprint(item))
			}
		}
	}
	return out
}

func resolvePosition(params map[string]any, key string, existing []float64, defaultEdge string) (float64, bool) {
	raw, ok := params[key]
	var mode string
	if !ok || raw == nil || strings.TrimSpace(fmt.Sprint(raw)) == "" {
		mode = defaultEdge
	} else {
		switch v := raw.(type) {
		case float64:
			return v, true
		case int:
			return float64(v), true
		case string:
			s := strings.ToLower(strings.TrimSpace(v))
			if s == "top" || s == "bottom" {
				mode = s
			} else {
				f, err := strconv.ParseFloat(s, 64)
				if err != nil {
					return 0, false
				}
				return f, true
			}
		default:
			return 0, false
		}
	}

	if len(existing) == 0 {
		return posStep, true
	}
	minPos, maxPos := existing[0], existing[0]
	for _, p := range existing[1:] {
		if p < minPos {
			minPos = p
		}
		if p > maxPos {
			maxPos = p
		}
	}
	if mode == "top" {
		if minPos <= 0 {
			return minPos - posStep, true
		}
		return minPos / 2.0, true
	}
	return maxPos + posStep, true
}

func isValidCallbackURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Host != ""
}

func secretForCredential(cred saasutil.Credential) string {
	if cred.ClientSecret != "" {
		return cred.ClientSecret
	}
	if cred.Password != "" {
		return cred.Password
	}
	if cred.Metadata != nil {
		if s := cred.Metadata["secret"]; s != "" {
			return s
		}
		if s := cred.Metadata["api_secret"]; s != "" {
			return s
		}
	}
	return DefaultAPISecret
}

func memberToCreator(m Member) *ActionMemberCreator {
	return &ActionMemberCreator{
		ID:        m.ID,
		Username:  m.Username,
		FullName:  m.FullName,
		Initials:  m.Initials,
		AvatarURL: m.AvatarURL,
	}
}

func defaultBoardPrefs() map[string]any {
	return map[string]any{
		"permissionLevel": "private",
		"voting":          "disabled",
		"comments":        "members",
		"invitations":     "members",
		"selfJoin":        true,
		"cardCovers":      true,
		"background":      "blue",
	}
}

func defaultLabelNamesMap() map[string]string {
	m := make(map[string]string, len(defaultLabelColors))
	for _, c := range defaultLabelColors {
		m[c] = ""
	}
	return m
}

func slugify(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func computeInitials(name string) string {
	fields := strings.Fields(name)
	if len(fields) == 0 {
		return "U"
	}
	if len(fields) == 1 {
		r := []rune(fields[0])
		if len(r) >= 2 {
			return strings.ToUpper(string(r[:2]))
		}
		return strings.ToUpper(string(r[:1]))
	}
	return strings.ToUpper(string([]rune(fields[0])[0]) + string([]rune(fields[len(fields)-1])[0]))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func removeString(s []string, target string) []string {
	out := make([]string, 0, len(s))
	for _, item := range s {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}
