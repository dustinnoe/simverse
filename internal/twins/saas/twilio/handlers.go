package twilio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// ==================== Accounts ====================

func (t *Twin) routeAccounts(w http.ResponseWriter, r *http.Request, parts []string, cred saasutil.Credential) {
	// /2010-04-01/Accounts.json
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListAccounts(w, r)
		case http.MethodPost:
			t.handleCreateAccount(w, r, cred)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	accountSID := parts[0]
	acc, exists := t.getAccount(r.Context(), accountSID)
	if !exists {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}

	// /2010-04-01/Accounts/{AccountSid}.json
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			saasutil.WriteJSON(w, http.StatusOK, acc)
		case http.MethodPost:
			t.handleUpdateAccount(w, r, acc)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	// Subresources under /2010-04-01/Accounts/{AccountSid}/...
	switch parts[1] {
	case "Messages":
		t.routeMessages(w, r, acc.SID, parts[2:])
	case "Calls":
		t.routeCalls(w, r, acc.SID, parts[2:])
	case "IncomingPhoneNumbers":
		t.routeIncomingPhoneNumbers(w, r, acc.SID, parts[2:])
	default:
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
	}
}

func (t *Twin) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := t.listAccounts(r.Context())
	if err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Internal server error")
		return
	}

	wantName := strings.TrimSpace(r.URL.Query().Get("FriendlyName"))
	wantStatus := strings.TrimSpace(r.URL.Query().Get("Status"))
	filtered := make([]Account, 0, len(accounts))
	for _, a := range accounts {
		if wantName != "" && !strings.EqualFold(a.FriendlyName, wantName) {
			continue
		}
		if wantStatus != "" && !strings.EqualFold(a.Status, wantStatus) {
			continue
		}
		filtered = append(filtered, a)
	}

	saasutil.WriteJSON(w, http.StatusOK, paginate2010(r, "/2010-04-01/Accounts.json", "accounts", filtered))
}

func (t *Twin) handleCreateAccount(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}
	friendly := saasutil.StringParam(params, "FriendlyName")
	sid := saasutil.RandomID("AC", 16)
	if friendly == "" {
		friendly = "Subaccount " + sid[len(sid)-4:]
	}
	token := saasutil.RandomID("sim_twilio_tok_", 12)
	now := nowRFC1123Z()
	acc := Account{
		SID:             sid,
		FriendlyName:    friendly,
		Status:          "active",
		Type:            "Full",
		OwnerAccountSID: t.resolveAccountSID(cred),
		AuthToken:       token,
		DateCreated:     now,
		DateUpdated:     now,
		URI:             accountURI(sid),
		SubresourceURIs: accountSubresourceURIs(sid),
	}
	if err := t.repo.Put(r.Context(), kindAccount, acc.SID, acc); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to persist account")
		return
	}
	_ = t.auth.Put(r.Context(), saasutil.Credential{
		ID:       "acct-cred-" + acc.SID,
		Kind:     saasutil.AuthKindBasic,
		Username: acc.SID,
		Password: acc.AuthToken,
		Token:    acc.AuthToken,
		Owner:    acc.SID,
		TenantID: acc.SID,
	})
	saasutil.WriteJSON(w, http.StatusCreated, acc)
}

func (t *Twin) handleUpdateAccount(w http.ResponseWriter, r *http.Request, acc Account) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}
	if fn := saasutil.StringParam(params, "FriendlyName"); fn != "" {
		acc.FriendlyName = fn
	}
	if st := strings.ToLower(saasutil.StringParam(params, "Status")); st != "" {
		if st != "active" && st != "suspended" && st != "closed" {
			writeTwilioError(w, http.StatusBadRequest, 20001, "Status must be one of active, suspended, closed")
			return
		}
		acc.Status = st
	}
	acc.DateUpdated = nowRFC1123Z()
	if err := t.repo.Put(r.Context(), kindAccount, acc.SID, acc); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update account")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, acc)
}

// ==================== Messages (SMS / WhatsApp) ====================

func (t *Twin) routeMessages(w http.ResponseWriter, r *http.Request, accountSID string, parts []string) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListMessages(w, r, accountSID)
		case http.MethodPost:
			t.handleCreateMessage(w, r, accountSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	if len(parts) == 1 {
		msgSID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetMessage(w, r, accountSID, msgSID)
		case http.MethodPost:
			t.handleUpdateMessage(w, r, accountSID, msgSID)
		case http.MethodDelete:
			t.handleDeleteMessage(w, r, accountSID, msgSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
}

func (t *Twin) handleCreateMessage(w http.ResponseWriter, r *http.Request, accountSID string) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}

	to := saasutil.StringParam(params, "To")
	from := saasutil.StringParam(params, "From")
	messagingServiceSID := saasutil.StringParam(params, "MessagingServiceSid")
	body := saasutil.StringParam(params, "Body")
	statusCallback := saasutil.StringParam(params, "StatusCallback")
	mediaURLs := extractStringSlice(params, "MediaUrl")

	if to == "" {
		writeTwilioError(w, http.StatusBadRequest, 21211, "A 'To' phone number is required.")
		return
	}
	if from == "" && messagingServiceSID == "" {
		writeTwilioError(w, http.StatusBadRequest, 20001, "A 'From' phone number or 'MessagingServiceSid' is required.")
		return
	}
	if body == "" && len(mediaURLs) == 0 {
		writeTwilioError(w, http.StatusBadRequest, 21602, "Message body is required when no MediaUrl is provided.")
		return
	}

	if from == "" && messagingServiceSID != "" {
		// Derive sender number from provisioned phone numbers if available, or default simulated sender.
		from = "+15550100000"
		if nums, err := t.listPhoneNumbersForAccount(r.Context(), accountSID); err == nil && len(nums) > 0 {
			from = nums[0].PhoneNumber
		}
	}

	var msSIDPtr *string
	if messagingServiceSID != "" {
		msSIDPtr = strPtr(messagingServiceSID)
	}

	sid := saasutil.RandomID("SM", 16)
	now := nowRFC1123Z()
	today := time.Now().UTC().Format("2006-01-02")
	uri := fmt.Sprintf("/%s/Accounts/%s/Messages/%s.json", APIVersion, accountSID, sid)

	// Return initial queued snapshot on POST 201, matching Twilio's documented response.
	queuedMsg := Message{
		SID:                 sid,
		AccountSID:          accountSID,
		To:                  to,
		From:                from,
		MessagingServiceSID: msSIDPtr,
		Body:                body,
		Status:              "queued",
		Direction:           "outbound-api",
		NumSegments:         computeNumSegments(body),
		NumMedia:            strconv.Itoa(len(mediaURLs)),
		MediaURLs:           mediaURLs,
		Price:               nil,
		PriceUnit:           "USD",
		APIVersion:          APIVersion,
		DateCreated:         now,
		DateUpdated:         now,
		DateSent:            nil,
		URI:                 uri,
		SubresourceURIs: map[string]string{
			"media": fmt.Sprintf("/%s/Accounts/%s/Messages/%s/Media.json", APIVersion, accountSID, sid),
		},
		DateSentDay:    today,
		StatusCallback: statusCallback,
		CreatedUnix:    time.Now().Unix(),
	}

	// Transition persisted message from queued -> delivered deterministically.
	deliveredMsg := queuedMsg
	deliveredMsg.Status = "delivered"
	deliveredMsg.DateSent = strPtr(now)
	deliveredMsg.DateUpdated = now
	deliveredMsg.Price = strPtr("-0.00790")

	if err := t.repo.Put(r.Context(), kindMessage, deliveredMsg.SID, deliveredMsg); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to persist message")
		return
	}

	if statusCallback != "" {
		cbParams := url.Values{}
		cbParams.Set("AccountSid", accountSID)
		cbParams.Set("ApiVersion", APIVersion)
		cbParams.Set("From", deliveredMsg.From)
		cbParams.Set("MessageSid", deliveredMsg.SID)
		cbParams.Set("MessageStatus", "delivered")
		cbParams.Set("SmsSid", deliveredMsg.SID)
		cbParams.Set("SmsStatus", "delivered")
		cbParams.Set("To", deliveredMsg.To)
		t.dispatchStatusCallback(r.Context(), deliveredMsg.SID, "message.delivered", accountSID, statusCallback, cbParams)
	}

	saasutil.WriteJSON(w, http.StatusCreated, queuedMsg.toResponse())
}

func (t *Twin) handleListMessages(w http.ResponseWriter, r *http.Request, accountSID string) {
	recs, err := t.repo.List(r.Context(), kindMessage)
	if err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to list messages")
		return
	}

	q := r.URL.Query()
	wantTo := normalizePhoneQuery(q.Get("To"))
	wantFrom := normalizePhoneQuery(q.Get("From"))
	wantDateSent := strings.TrimSpace(q.Get("DateSent"))
	wantDateSentGTE := strings.TrimSpace(q.Get("DateSent>"))
	wantDateSentLTE := strings.TrimSpace(q.Get("DateSent<"))
	// Go parses "DateSent>=2026-01-01" as key="DateSent>", value="=2026-01-01" or key="DateSent>="
	if strings.HasPrefix(wantDateSentGTE, "=") {
		wantDateSentGTE = strings.TrimPrefix(wantDateSentGTE, "=")
	}
	if v := strings.TrimSpace(q.Get("DateSent>=")); v != "" {
		wantDateSentGTE = v
	}
	if strings.HasPrefix(wantDateSentLTE, "=") {
		wantDateSentLTE = strings.TrimPrefix(wantDateSentLTE, "=")
	}
	if v := strings.TrimSpace(q.Get("DateSent<=")); v != "" {
		wantDateSentLTE = v
	}

	type msgRec struct {
		msg   Message
		recID string
	}
	matched := make([]msgRec, 0, len(recs))
	for _, rec := range recs {
		var m Message
		if err := json.Unmarshal(rec.Payload, &m); err != nil {
			continue
		}
		if m.AccountSID != accountSID {
			continue
		}
		if wantTo != "" && m.To != wantTo {
			continue
		}
		if wantFrom != "" && m.From != wantFrom {
			continue
		}
		day := m.DateSentDay
		if day == "" && m.DateSent != nil {
			day = extractDay(*m.DateSent)
		}
		if wantDateSent != "" && day != wantDateSent {
			continue
		}
		if wantDateSentGTE != "" && day < wantDateSentGTE {
			continue
		}
		if wantDateSentLTE != "" && day > wantDateSentLTE {
			continue
		}
		matched = append(matched, msgRec{msg: m, recID: rec.ID})
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].msg.CreatedUnix != matched[j].msg.CreatedUnix {
			return matched[i].msg.CreatedUnix > matched[j].msg.CreatedUnix
		}
		return matched[i].recID > matched[j].recID
	})

	respItems := make([]messageResponse, len(matched))
	for i, mr := range matched {
		respItems[i] = mr.msg.toResponse()
	}

	basePath := fmt.Sprintf("/%s/Accounts/%s/Messages.json", APIVersion, accountSID)
	saasutil.WriteJSON(w, http.StatusOK, paginate2010(r, basePath, "messages", respItems))
}

func (t *Twin) handleGetMessage(w http.ResponseWriter, r *http.Request, accountSID, msgSID string) {
	var msg Message
	if err := t.repo.Get(r.Context(), kindMessage, msgSID, &msg); err != nil || msg.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, msg.toResponse())
}

func (t *Twin) handleUpdateMessage(w http.ResponseWriter, r *http.Request, accountSID, msgSID string) {
	var msg Message
	if err := t.repo.Get(r.Context(), kindMessage, msgSID, &msg); err != nil || msg.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}
	if _, hasBody := params["Body"]; hasBody {
		msg.Body = saasutil.StringParam(params, "Body")
		msg.NumSegments = computeNumSegments(msg.Body)
	}
	if st := strings.ToLower(saasutil.StringParam(params, "Status")); st != "" {
		msg.Status = st
	}
	msg.DateUpdated = nowRFC1123Z()
	if err := t.repo.Put(r.Context(), kindMessage, msg.SID, msg); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update message")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, msg.toResponse())
}

func (t *Twin) handleDeleteMessage(w http.ResponseWriter, r *http.Request, accountSID, msgSID string) {
	var msg Message
	if err := t.repo.Get(r.Context(), kindMessage, msgSID, &msg); err != nil || msg.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindMessage, msgSID)
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Calls (Voice) ====================

func (t *Twin) routeCalls(w http.ResponseWriter, r *http.Request, accountSID string, parts []string) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListCalls(w, r, accountSID)
		case http.MethodPost:
			t.handleCreateCall(w, r, accountSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	if len(parts) == 1 {
		callSID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetCall(w, r, accountSID, callSID)
		case http.MethodPost:
			t.handleUpdateCall(w, r, accountSID, callSID)
		case http.MethodDelete:
			t.handleDeleteCall(w, r, accountSID, callSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
}

func (t *Twin) handleCreateCall(w http.ResponseWriter, r *http.Request, accountSID string) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}
	to := saasutil.StringParam(params, "To")
	from := saasutil.StringParam(params, "From")
	callURL := saasutil.StringParam(params, "Url")
	twiml := saasutil.StringParam(params, "Twiml")
	appSID := saasutil.StringParam(params, "ApplicationSid")
	statusCallback := saasutil.StringParam(params, "StatusCallback")

	if to == "" {
		writeTwilioError(w, http.StatusBadRequest, 21201, "No 'To' number is specified.")
		return
	}
	if from == "" {
		writeTwilioError(w, http.StatusBadRequest, 21202, "No 'From' number is specified.")
		return
	}
	if callURL == "" && twiml == "" && appSID == "" {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Url, Twiml, or ApplicationSid is required.")
		return
	}

	sid := saasutil.RandomID("CA", 16)
	now := nowRFC1123Z()
	call := Call{
		SID:            sid,
		AccountSID:     accountSID,
		To:             to,
		ToFormatted:    to,
		From:           from,
		FromFormatted:  from,
		Status:         "queued",
		Direction:      "outbound-api",
		Duration:       nil,
		Price:          nil,
		PriceUnit:      "USD",
		APIVersion:     APIVersion,
		DateCreated:    now,
		DateUpdated:    now,
		StartTime:      nil,
		EndTime:        nil,
		URI:            fmt.Sprintf("/%s/Accounts/%s/Calls/%s.json", APIVersion, accountSID, sid),
		SubresourceURIs: map[string]string{
			"recordings": fmt.Sprintf("/%s/Accounts/%s/Calls/%s/Recordings.json", APIVersion, accountSID, sid),
		},
		URL:            callURL,
		Twiml:          twiml,
		ApplicationSID: appSID,
		StatusCallback: statusCallback,
		StartDay:       time.Now().UTC().Format("2006-01-02"),
		CreatedUnix:    time.Now().Unix(),
	}

	if err := t.repo.Put(r.Context(), kindCall, call.SID, call); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to persist call")
		return
	}

	if statusCallback != "" {
		cbParams := url.Values{}
		cbParams.Set("AccountSid", accountSID)
		cbParams.Set("ApiVersion", APIVersion)
		cbParams.Set("CallSid", call.SID)
		cbParams.Set("CallStatus", call.Status)
		cbParams.Set("Direction", call.Direction)
		cbParams.Set("From", call.From)
		cbParams.Set("To", call.To)
		t.dispatchStatusCallback(r.Context(), call.SID, "call.queued", accountSID, statusCallback, cbParams)
	}

	saasutil.WriteJSON(w, http.StatusCreated, call.toResponse())
}

func (t *Twin) handleListCalls(w http.ResponseWriter, r *http.Request, accountSID string) {
	recs, err := t.repo.List(r.Context(), kindCall)
	if err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to list calls")
		return
	}

	q := r.URL.Query()
	wantTo := normalizePhoneQuery(q.Get("To"))
	wantFrom := normalizePhoneQuery(q.Get("From"))
	wantStatus := strings.ToLower(strings.TrimSpace(q.Get("Status")))
	wantStart := strings.TrimSpace(q.Get("StartTime"))

	type callRec struct {
		call  Call
		recID string
	}
	matched := make([]callRec, 0, len(recs))
	for _, rec := range recs {
		var c Call
		if err := json.Unmarshal(rec.Payload, &c); err != nil {
			continue
		}
		if c.AccountSID != accountSID {
			continue
		}
		if wantTo != "" && c.To != wantTo {
			continue
		}
		if wantFrom != "" && c.From != wantFrom {
			continue
		}
		if wantStatus != "" && strings.ToLower(c.Status) != wantStatus {
			continue
		}
		if wantStart != "" && c.StartDay != wantStart {
			continue
		}
		matched = append(matched, callRec{call: c, recID: rec.ID})
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].call.CreatedUnix != matched[j].call.CreatedUnix {
			return matched[i].call.CreatedUnix > matched[j].call.CreatedUnix
		}
		return matched[i].recID > matched[j].recID
	})

	respItems := make([]callResponse, len(matched))
	for i, cr := range matched {
		respItems[i] = cr.call.toResponse()
	}

	basePath := fmt.Sprintf("/%s/Accounts/%s/Calls.json", APIVersion, accountSID)
	saasutil.WriteJSON(w, http.StatusOK, paginate2010(r, basePath, "calls", respItems))
}

func (t *Twin) handleGetCall(w http.ResponseWriter, r *http.Request, accountSID, callSID string) {
	var call Call
	if err := t.repo.Get(r.Context(), kindCall, callSID, &call); err != nil || call.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, call.toResponse())
}

func (t *Twin) handleUpdateCall(w http.ResponseWriter, r *http.Request, accountSID, callSID string) {
	var call Call
	if err := t.repo.Get(r.Context(), kindCall, callSID, &call); err != nil || call.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}

	now := nowRFC1123Z()
	statusChanged := false
	if newStatus := strings.ToLower(saasutil.StringParam(params, "Status")); newStatus != "" {
		switch newStatus {
		case "completed", "canceled", "in-progress", "ringing":
			call.Status = newStatus
			statusChanged = true
			if newStatus == "in-progress" && call.StartTime == nil {
				call.StartTime = strPtr(now)
			}
			if newStatus == "completed" {
				if call.StartTime == nil {
					call.StartTime = strPtr(call.DateCreated)
				}
				call.EndTime = strPtr(now)
				dur := time.Now().Unix() - call.CreatedUnix
				if dur < 1 {
					dur = 1
				}
				call.Duration = strPtr(strconv.FormatInt(dur, 10))
				call.Price = strPtr("-0.01400")
			}
			if newStatus == "canceled" {
				call.EndTime = strPtr(now)
				call.Duration = strPtr("0")
			}
		default:
			writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid Status value: must be completed or canceled")
			return
		}
	}

	if u := saasutil.StringParam(params, "Url"); u != "" {
		call.URL = u
	}
	if tw := saasutil.StringParam(params, "Twiml"); tw != "" {
		call.Twiml = tw
	}
	if cb := saasutil.StringParam(params, "StatusCallback"); cb != "" {
		call.StatusCallback = cb
	}
	call.DateUpdated = now

	if err := t.repo.Put(r.Context(), kindCall, call.SID, call); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update call")
		return
	}

	if statusChanged && call.StatusCallback != "" {
		cbParams := url.Values{}
		cbParams.Set("AccountSid", accountSID)
		cbParams.Set("ApiVersion", APIVersion)
		cbParams.Set("CallSid", call.SID)
		cbParams.Set("CallStatus", call.Status)
		cbParams.Set("Direction", call.Direction)
		cbParams.Set("From", call.From)
		cbParams.Set("To", call.To)
		if call.Duration != nil {
			cbParams.Set("CallDuration", *call.Duration)
		}
		t.dispatchStatusCallback(r.Context(), call.SID, "call."+call.Status, accountSID, call.StatusCallback, cbParams)
	}

	saasutil.WriteJSON(w, http.StatusOK, call.toResponse())
}

func (t *Twin) handleDeleteCall(w http.ResponseWriter, r *http.Request, accountSID, callSID string) {
	var call Call
	if err := t.repo.Get(r.Context(), kindCall, callSID, &call); err != nil || call.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindCall, callSID)
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Incoming Phone Numbers ====================

func (t *Twin) routeIncomingPhoneNumbers(w http.ResponseWriter, r *http.Request, accountSID string, parts []string) {
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListPhoneNumbers(w, r, accountSID)
		case http.MethodPost:
			t.handleCreatePhoneNumber(w, r, accountSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	if len(parts) == 1 {
		pnSID := parts[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetPhoneNumber(w, r, accountSID, pnSID)
		case http.MethodPost:
			t.handleUpdatePhoneNumber(w, r, accountSID, pnSID)
		case http.MethodDelete:
			t.handleDeletePhoneNumber(w, r, accountSID, pnSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
}

func (t *Twin) listPhoneNumbersForAccount(ctx context.Context, accountSID string) ([]IncomingPhoneNumber, error) {
	recs, err := t.repo.List(ctx, kindPhoneNumber)
	if err != nil {
		return nil, err
	}
	out := make([]IncomingPhoneNumber, 0, len(recs))
	for _, rec := range recs {
		var pn IncomingPhoneNumber
		if err := json.Unmarshal(rec.Payload, &pn); err != nil {
			continue
		}
		if pn.AccountSID == accountSID {
			out = append(out, pn)
		}
	}
	return out, nil
}

func (t *Twin) handleListPhoneNumbers(w http.ResponseWriter, r *http.Request, accountSID string) {
	nums, err := t.listPhoneNumbersForAccount(r.Context(), accountSID)
	if err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to list phone numbers")
		return
	}
	q := r.URL.Query()
	wantNum := normalizePhoneQuery(q.Get("PhoneNumber"))
	wantFriendly := strings.TrimSpace(q.Get("FriendlyName"))

	filtered := make([]IncomingPhoneNumber, 0, len(nums))
	for _, pn := range nums {
		if wantNum != "" && pn.PhoneNumber != wantNum {
			continue
		}
		if wantFriendly != "" && !strings.EqualFold(pn.FriendlyName, wantFriendly) {
			continue
		}
		filtered = append(filtered, pn)
	}

	basePath := fmt.Sprintf("/%s/Accounts/%s/IncomingPhoneNumbers.json", APIVersion, accountSID)
	saasutil.WriteJSON(w, http.StatusOK, paginate2010(r, basePath, "incoming_phone_numbers", filtered))
}

func (t *Twin) handleCreatePhoneNumber(w http.ResponseWriter, r *http.Request, accountSID string) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}
	phoneNumber := saasutil.StringParam(params, "PhoneNumber")
	areaCode := saasutil.StringParam(params, "AreaCode")
	if phoneNumber == "" && areaCode == "" {
		writeTwilioError(w, http.StatusBadRequest, 20001, "PhoneNumber or AreaCode is required.")
		return
	}
	if phoneNumber == "" {
		phoneNumber = "+1" + areaCode + "555" + generateOTPCode(4)
	}

	friendly := saasutil.StringParam(params, "FriendlyName")
	if friendly == "" {
		friendly = phoneNumber
	}
	smsMethod := saasutil.StringParam(params, "SmsMethod")
	if smsMethod == "" {
		smsMethod = http.MethodPost
	}
	voiceMethod := saasutil.StringParam(params, "VoiceMethod")
	if voiceMethod == "" {
		voiceMethod = http.MethodPost
	}
	cbMethod := saasutil.StringParam(params, "StatusCallbackMethod")
	if cbMethod == "" {
		cbMethod = http.MethodPost
	}

	sid := saasutil.RandomID("PN", 16)
	now := nowRFC1123Z()
	pn := IncomingPhoneNumber{
		SID:                  sid,
		AccountSID:           accountSID,
		PhoneNumber:          phoneNumber,
		FriendlyName:         friendly,
		APIVersion:           APIVersion,
		Capabilities:         PhoneCapabilities{Voice: true, SMS: true, MMS: true, Fax: false},
		SMSURL:               saasutil.StringParam(params, "SmsUrl"),
		SMSMethod:            smsMethod,
		VoiceURL:             saasutil.StringParam(params, "VoiceUrl"),
		VoiceMethod:          voiceMethod,
		StatusCallback:       saasutil.StringParam(params, "StatusCallback"),
		StatusCallbackMethod: cbMethod,
		Status:               "in-use",
		DateCreated:          now,
		DateUpdated:          now,
		URI:                  fmt.Sprintf("/%s/Accounts/%s/IncomingPhoneNumbers/%s.json", APIVersion, accountSID, sid),
		CreatedUnix:          time.Now().Unix(),
	}

	if err := t.repo.Put(r.Context(), kindPhoneNumber, pn.SID, pn); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to provision phone number")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, pn)
}

func (t *Twin) handleGetPhoneNumber(w http.ResponseWriter, r *http.Request, accountSID, pnSID string) {
	var pn IncomingPhoneNumber
	if err := t.repo.Get(r.Context(), kindPhoneNumber, pnSID, &pn); err != nil || pn.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pn)
}

func (t *Twin) handleUpdatePhoneNumber(w http.ResponseWriter, r *http.Request, accountSID, pnSID string) {
	var pn IncomingPhoneNumber
	if err := t.repo.Get(r.Context(), kindPhoneNumber, pnSID, &pn); err != nil || pn.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 20001, "Invalid request body")
		return
	}
	if v := saasutil.StringParam(params, "FriendlyName"); v != "" {
		pn.FriendlyName = v
	}
	if _, ok := params["SmsUrl"]; ok {
		pn.SMSURL = saasutil.StringParam(params, "SmsUrl")
	}
	if v := saasutil.StringParam(params, "SmsMethod"); v != "" {
		pn.SMSMethod = v
	}
	if _, ok := params["VoiceUrl"]; ok {
		pn.VoiceURL = saasutil.StringParam(params, "VoiceUrl")
	}
	if v := saasutil.StringParam(params, "VoiceMethod"); v != "" {
		pn.VoiceMethod = v
	}
	if _, ok := params["StatusCallback"]; ok {
		pn.StatusCallback = saasutil.StringParam(params, "StatusCallback")
	}
	if v := saasutil.StringParam(params, "StatusCallbackMethod"); v != "" {
		pn.StatusCallbackMethod = v
	}
	pn.DateUpdated = nowRFC1123Z()
	if err := t.repo.Put(r.Context(), kindPhoneNumber, pn.SID, pn); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update phone number")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, pn)
}

func (t *Twin) handleDeletePhoneNumber(w http.ResponseWriter, r *http.Request, accountSID, pnSID string) {
	var pn IncomingPhoneNumber
	if err := t.repo.Get(r.Context(), kindPhoneNumber, pnSID, &pn); err != nil || pn.AccountSID != accountSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindPhoneNumber, pnSID)
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Verify v2 ====================

func (t *Twin) routeVerifyServices(w http.ResponseWriter, r *http.Request, parts []string, cred saasutil.Credential) {
	// /v2/Services
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListVerifyServices(w, r)
		case http.MethodPost:
			t.handleCreateVerifyService(w, r, cred)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	serviceSID := parts[0]
	// /v2/Services/{Sid}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetVerifyService(w, r, serviceSID)
		case http.MethodPost:
			t.handleUpdateVerifyService(w, r, serviceSID)
		case http.MethodDelete:
			t.handleDeleteVerifyService(w, r, serviceSID)
		default:
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
		}
		return
	}

	var svc VerifyService
	if err := t.repo.Get(r.Context(), kindVerifyService, serviceSID, &svc); err != nil {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}

	switch parts[1] {
	case "Verifications":
		if len(parts) == 2 {
			if r.Method == http.MethodPost {
				t.handleCreateVerification(w, r, svc)
				return
			}
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
			return
		}
		if len(parts) == 3 {
			verSID := parts[2]
			switch r.Method {
			case http.MethodGet:
				t.handleGetVerification(w, r, svc.SID, verSID)
			case http.MethodPost:
				t.handleUpdateVerification(w, r, svc.SID, verSID)
			default:
				writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
			}
			return
		}
	case "VerificationCheck":
		if len(parts) == 2 {
			if r.Method == http.MethodPost {
				t.handleVerificationCheck(w, r, svc)
				return
			}
			writeTwilioError(w, http.StatusMethodNotAllowed, 20405, "Method not allowed")
			return
		}
	}

	writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
}

func (t *Twin) handleListVerifyServices(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindVerifyService)
	if err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to list verify services")
		return
	}
	services := make([]VerifyService, 0, len(recs))
	for _, rec := range recs {
		var svc VerifyService
		if err := json.Unmarshal(rec.Payload, &svc); err == nil {
			services = append(services, svc)
		}
	}

	pageSize := saasutil.IntQuery(r, "PageSize", 50, 1000)
	if pageSize <= 0 {
		pageSize = 50
	}
	page := saasutil.IntQuery(r, "Page", 0, 100000)
	slice, hasMore := saasutil.PaginateSlice(services, page*pageSize, pageSize)
	if slice == nil {
		slice = []VerifyService{}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"services": slice,
		"meta":     t.paginateVerifyV2(r, "/v2/Services", "services", len(services), page, pageSize, hasMore),
	})
}

func (t *Twin) handleCreateVerifyService(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid request body")
		return
	}
	friendly := saasutil.StringParam(params, "FriendlyName")
	if friendly == "" {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: FriendlyName is required")
		return
	}
	codeLen := 6
	if rawLen := saasutil.StringParam(params, "CodeLength"); rawLen != "" {
		n, err := strconv.Atoi(rawLen)
		if err != nil || n < 4 || n > 10 {
			writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: CodeLength must be between 4 and 10")
			return
		}
		codeLen = n
	}

	sid := saasutil.RandomID("VA", 16)
	now := nowRFC3339()
	svcURL := fmt.Sprintf("https://verify.twilio.%s/v2/Services/%s", t.tld, sid)
	svc := VerifyService{
		SID:                      sid,
		AccountSID:               t.resolveAccountSID(cred),
		FriendlyName:             friendly,
		CodeLength:               codeLen,
		LookupEnabled:            parseBoolParam(params, "LookupEnabled", false),
		PSD2Enabled:              parseBoolParam(params, "Psd2Enabled", false),
		SkipSMSToLandlines:       parseBoolParam(params, "SkipSmsToLandlines", false),
		DTMFInputRequired:        parseBoolParam(params, "DtmfInputRequired", true),
		DoNotShareWarningEnabled: parseBoolParam(params, "DoNotShareWarningEnabled", false),
		CustomCodeEnabled:        parseBoolParam(params, "CustomCodeEnabled", true),
		DateCreated:              now,
		DateUpdated:              now,
		URL:                      svcURL,
		Links: map[string]string{
			"verifications":       svcURL + "/Verifications",
			"verification_checks": svcURL + "/VerificationCheck",
		},
		CreatedUnix: time.Now().Unix(),
	}

	if err := t.repo.Put(r.Context(), kindVerifyService, svc.SID, svc); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to persist verify service")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, svc)
}

func (t *Twin) handleGetVerifyService(w http.ResponseWriter, r *http.Request, sid string) {
	var svc VerifyService
	if err := t.repo.Get(r.Context(), kindVerifyService, sid, &svc); err != nil {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, svc)
}

func (t *Twin) handleUpdateVerifyService(w http.ResponseWriter, r *http.Request, sid string) {
	var svc VerifyService
	if err := t.repo.Get(r.Context(), kindVerifyService, sid, &svc); err != nil {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid request body")
		return
	}
	if fn := saasutil.StringParam(params, "FriendlyName"); fn != "" {
		svc.FriendlyName = fn
	}
	if rawLen := saasutil.StringParam(params, "CodeLength"); rawLen != "" {
		n, err := strconv.Atoi(rawLen)
		if err != nil || n < 4 || n > 10 {
			writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: CodeLength must be between 4 and 10")
			return
		}
		svc.CodeLength = n
	}
	svc.DateUpdated = nowRFC3339()
	if err := t.repo.Put(r.Context(), kindVerifyService, svc.SID, svc); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update verify service")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, svc)
}

func (t *Twin) handleDeleteVerifyService(w http.ResponseWriter, r *http.Request, sid string) {
	var svc VerifyService
	if err := t.repo.Get(r.Context(), kindVerifyService, sid, &svc); err != nil {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	_, _ = t.repo.Delete(r.Context(), kindVerifyService, sid)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleCreateVerification(w http.ResponseWriter, r *http.Request, svc VerifyService) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid request body")
		return
	}
	to := saasutil.StringParam(params, "To")
	channel := strings.ToLower(saasutil.StringParam(params, "Channel"))
	if to == "" {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: To is required")
		return
	}
	switch channel {
	case "sms", "email", "call", "whatsapp":
	default:
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: Channel must be one of sms, email, call, whatsapp")
		return
	}

	code := saasutil.StringParam(params, "CustomCode")
	if code == "" {
		code = generateOTPCode(svc.CodeLength)
	}

	sid := saasutil.RandomID("VE", 16)
	now := nowRFC3339()
	ver := Verification{
		SID:        sid,
		ServiceSID: svc.SID,
		AccountSID: svc.AccountSID,
		To:         to,
		Channel:    channel,
		Status:     "pending",
		Valid:      false,
		Code:       code,
		Lookup:     map[string]any{},
		SendCodeAttempts: []SendCodeAttempt{
			{
				Time:       now,
				Channel:    channel,
				AttemptSID: saasutil.RandomID("VL", 16),
			},
		},
		DateCreated: now,
		DateUpdated: now,
		URL:         fmt.Sprintf("https://verify.twilio.%s/v2/Services/%s/Verifications/%s", t.tld, svc.SID, sid),
		CreatedUnix: time.Now().Unix(),
	}

	if err := t.repo.Put(r.Context(), kindVerification, ver.SID, ver); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to persist verification")
		return
	}
	saasutil.WriteJSON(w, http.StatusCreated, ver)
}

func (t *Twin) handleGetVerification(w http.ResponseWriter, r *http.Request, serviceSID, verSID string) {
	var ver Verification
	if err := t.repo.Get(r.Context(), kindVerification, verSID, &ver); err != nil || ver.ServiceSID != serviceSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ver)
}

func (t *Twin) handleUpdateVerification(w http.ResponseWriter, r *http.Request, serviceSID, verSID string) {
	var ver Verification
	if err := t.repo.Get(r.Context(), kindVerification, verSID, &ver); err != nil || ver.ServiceSID != serviceSID {
		writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
		return
	}
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid request body")
		return
	}
	st := strings.ToLower(saasutil.StringParam(params, "Status"))
	if st != "canceled" && st != "approved" {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: Status must be canceled or approved")
		return
	}
	ver.Status = st
	if st == "approved" {
		ver.Valid = true
	}
	ver.DateUpdated = nowRFC3339()
	if err := t.repo.Put(r.Context(), kindVerification, ver.SID, ver); err != nil {
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update verification")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, ver)
}

func (t *Twin) handleVerificationCheck(w http.ResponseWriter, r *http.Request, svc VerifyService) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid request body")
		return
	}
	to := saasutil.StringParam(params, "To")
	verSID := saasutil.StringParam(params, "VerificationSid")
	code := saasutil.StringParam(params, "Code")

	if to == "" && verSID == "" {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: To or VerificationSid is required")
		return
	}
	if code == "" {
		writeTwilioError(w, http.StatusBadRequest, 60200, "Invalid parameter: Code is required")
		return
	}

	active, err := t.findLatestPendingVerification(r.Context(), svc.SID, to, verSID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeTwilioError(w, http.StatusNotFound, 20404, fmt.Sprintf("The requested resource %s was not found", r.URL.Path))
			return
		}
		writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to check verification")
		return
	}

	now := nowRFC3339()
	if active.Code == code {
		active.Status = "approved"
		active.Valid = true
		active.DateUpdated = now
		if err := t.repo.Put(r.Context(), kindVerification, active.SID, active); err != nil {
			writeTwilioError(w, http.StatusInternalServerError, 20500, "Failed to update verification")
			return
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, VerificationCheckResponse{
		SID:         active.SID,
		ServiceSID:  active.ServiceSID,
		AccountSID:  active.AccountSID,
		To:          active.To,
		Channel:     active.Channel,
		Status:      active.Status,
		Valid:       active.Valid,
		Amount:      active.Amount,
		Payee:       active.Payee,
		DateCreated: active.DateCreated,
		DateUpdated: active.DateUpdated,
	})
}

func (t *Twin) findLatestPendingVerification(ctx context.Context, serviceSID, to, verSID string) (Verification, error) {
	if verSID != "" {
		var ver Verification
		if err := t.repo.Get(ctx, kindVerification, verSID, &ver); err != nil {
			return Verification{}, store.ErrNotFound
		}
		if ver.ServiceSID != serviceSID || ver.Status != "pending" {
			return Verification{}, store.ErrNotFound
		}
		return ver, nil
	}

	recs, err := t.repo.List(ctx, kindVerification)
	if err != nil {
		return Verification{}, err
	}
	var found *Verification
	var foundRecID string
	for _, rec := range recs {
		var ver Verification
		if err := json.Unmarshal(rec.Payload, &ver); err != nil {
			continue
		}
		if ver.ServiceSID != serviceSID || ver.To != to || ver.Status != "pending" {
			continue
		}
		if found == nil || ver.CreatedUnix > found.CreatedUnix || (ver.CreatedUnix == found.CreatedUnix && rec.ID > foundRecID) {
			cp := ver
			found = &cp
			foundRecID = rec.ID
		}
	}
	if found == nil {
		return Verification{}, store.ErrNotFound
	}
	return *found, nil
}

// ==================== Helpers ====================

func extractStringSlice(params map[string]any, key string) []string {
	v, ok := params[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil
		}
		return []string{s}
	case []string:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func parseBoolParam(params map[string]any, key string, def bool) bool {
	raw := strings.ToLower(saasutil.StringParam(params, key))
	if raw == "" {
		return def
	}
	return raw == "true" || raw == "1" || raw == "yes"
}
