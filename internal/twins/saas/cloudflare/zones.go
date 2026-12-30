package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

var validDNSTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "TXT": true, "MX": true,
	"NS": true, "SRV": true, "CAA": true, "PTR": true, "HTTPS": true,
	"SVCB": true, "LOC": true, "SPF": true, "CERT": true, "DNSKEY": true,
	"DS": true, "NAPTR": true, "SMIMEA": true, "SSHFP": true, "TLSA": true,
	"URI": true,
}

var validAccessRuleModes = map[string]bool{
	"block":             true,
	"challenge":         true,
	"whitelist":         true,
	"js_challenge":      true,
	"managed_challenge": true,
}

var validAccessRuleTargets = map[string]bool{
	"ip":       true,
	"ip6":      true,
	"ip_range": true,
	"asn":      true,
	"country":  true,
}

var validRulesetKinds = map[string]bool{
	"zone":    true,
	"custom":  true,
	"managed": true,
	"root":    true,
}

func allowedAccessRuleModes() []string {
	return []string{"whitelist", "block", "challenge", "js_challenge", "managed_challenge"}
}

func isProxiableType(t string) bool {
	switch strings.ToUpper(t) {
	case "A", "AAAA", "CNAME":
		return true
	default:
		return false
	}
}

func normalizeDNSName(name, zoneName string) string {
	name = strings.TrimSpace(name)
	zoneName = strings.ToLower(strings.TrimSpace(zoneName))
	if name == "" || name == "@" {
		return zoneName
	}
	lower := strings.ToLower(strings.TrimSuffix(name, "."))
	if lower == zoneName || strings.HasSuffix(lower, "."+zoneName) {
		return lower
	}
	return lower + "." + zoneName
}

// ---------- Zones Routing ----------

func (t *Twin) routeZones(w http.ResponseWriter, r *http.Request, cred saasutil.Credential, segs []string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	// /client/v4/zones
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListZones(ctx, w, r)
		case http.MethodPost:
			t.handleCreateZone(ctx, w, r, cred)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	zoneID := segs[0]

	// /client/v4/zones/{zone_id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetZone(ctx, w, zoneID)
		case http.MethodPatch:
			t.handlePatchZone(ctx, w, r, zoneID)
		case http.MethodDelete:
			t.handleDeleteZone(ctx, w, zoneID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	switch segs[1] {
	case "purge_cache":
		if len(segs) == 2 && r.Method == http.MethodPost {
			t.handlePurgeCache(ctx, w, r, zoneID)
			return
		}
		if len(segs) == 2 {
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
			return
		}
	case "dns_records":
		t.routeDNSRecords(ctx, w, r, zoneID, segs[2:])
		return
	case "firewall":
		if len(segs) >= 4 && segs[2] == "access_rules" && segs[3] == "rules" {
			t.routeAccessRules(ctx, w, r, zoneID, segs[4:])
			return
		}
	case "rulesets":
		t.routeRulesets(ctx, w, r, zoneID, segs[2:])
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

// ---------- Zones Handlers ----------

func (t *Twin) handleListZones(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nameFilter := strings.ToLower(strings.TrimSpace(q.Get("name")))
	statusFilter := strings.ToLower(strings.TrimSpace(q.Get("status")))
	accountIDFilter := strings.TrimSpace(q.Get("account.id"))
	accountNameFilter := strings.ToLower(strings.TrimSpace(q.Get("account.name")))

	zones := t.listZones(ctx)
	filtered := make([]Zone, 0, len(zones))
	for _, z := range zones {
		if nameFilter != "" && !matchesCFFilter(z.Name, nameFilter) {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(z.Status, statusFilter) {
			continue
		}
		if accountIDFilter != "" && z.Account.ID != accountIDFilter {
			continue
		}
		if accountNameFilter != "" && !strings.EqualFold(z.Account.Name, accountNameFilter) {
			continue
		}
		filtered = append(filtered, z)
	}

	page, perPage := parsePagination(r, 20, 50)
	paged, info := paginateCF(filtered, page, perPage)
	writeCFSuccess(w, http.StatusOK, paged, info)
}

func (t *Twin) handleCreateZone(ctx context.Context, w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var body struct {
		Name      string      `json:"name"`
		Type      string      `json:"type"`
		Status    string      `json:"status"`
		JumpStart bool        `json:"jump_start"`
		Account   *AccountRef `json:"account"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1000, "Invalid JSON request body")
		return
	}
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Name), "."))
	if name == "" || !strings.Contains(name, ".") {
		writeCFError(w, http.StatusBadRequest, 1068, "Invalid domain name")
		return
	}
	for _, existing := range t.listZones(ctx) {
		if strings.EqualFold(existing.Name, name) {
			writeCFError(w, http.StatusBadRequest, 1061, name+" already exists")
			return
		}
	}

	zoneType := strings.ToLower(strings.TrimSpace(body.Type))
	if zoneType == "" {
		zoneType = "full"
	}
	if zoneType != "full" && zoneType != "partial" && zoneType != "secondary" {
		writeCFError(w, http.StatusBadRequest, 1000, "Invalid zone type: must be full, partial, or secondary")
		return
	}

	acct := AccountRef{
		ID:   firstNonEmpty(cred.TenantID, DefaultAccountID),
		Name: DefaultAccountName,
	}
	if body.Account != nil {
		if strings.TrimSpace(body.Account.ID) != "" {
			acct.ID = strings.TrimSpace(body.Account.ID)
		}
		if strings.TrimSpace(body.Account.Name) != "" {
			acct.Name = strings.TrimSpace(body.Account.Name)
		} else if a, err := t.getAccount(ctx, acct.ID); err == nil {
			acct.Name = a.Name
		}
	}

	status := strings.ToLower(strings.TrimSpace(body.Status))
	if status == "" {
		status = "active"
	}

	now := store.NowUTC()
	z := Zone{
		ID:              newCFID(),
		Name:            name,
		Status:          status,
		Paused:          false,
		Type:            zoneType,
		DevelopmentMode: 0,
		NameServers:     []string{"ns1.cloudflare." + t.tld, "ns2.cloudflare." + t.tld},
		CreatedOn:       now,
		ModifiedOn:      now,
		ActivatedOn:     now,
		Account:         acct,
		Plan:            defaultPlan(),
	}
	if err := t.repo.Put(ctx, kindZone, z.ID, z); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist zone")
		return
	}

	t.dispatchWebhookEvent(ctx, z.Account.ID, "zone.created", map[string]any{
		"zone_id":   z.ID,
		"zone_name": z.Name,
	})
	writeCFSuccess(w, http.StatusOK, z, nil)
}

func (t *Twin) handleGetZone(ctx context.Context, w http.ResponseWriter, zoneID string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}
	writeCFSuccess(w, http.StatusOK, z, nil)
}

func (t *Twin) handlePatchZone(ctx context.Context, w http.ResponseWriter, r *http.Request, zoneID string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}
	var body struct {
		Paused            *bool    `json:"paused"`
		VanityNameServers []string `json:"vanity_name_servers"`
		Type              *string  `json:"type"`
		Status            *string  `json:"status"`
		DevelopmentMode   *int     `json:"development_mode"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1000, "Invalid JSON request body")
		return
	}
	if body.Paused != nil {
		z.Paused = *body.Paused
	}
	if body.VanityNameServers != nil {
		z.VanityNameServers = body.VanityNameServers
	}
	if body.Type != nil {
		zt := strings.ToLower(strings.TrimSpace(*body.Type))
		if zt != "full" && zt != "partial" && zt != "secondary" {
			writeCFError(w, http.StatusBadRequest, 1000, "Invalid zone type")
			return
		}
		z.Type = zt
	}
	if body.Status != nil && strings.TrimSpace(*body.Status) != "" {
		z.Status = strings.ToLower(strings.TrimSpace(*body.Status))
	}
	if body.DevelopmentMode != nil {
		z.DevelopmentMode = *body.DevelopmentMode
	}
	z.ModifiedOn = store.NowUTC()

	if err := t.repo.Put(ctx, kindZone, z.ID, z); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to update zone")
		return
	}
	writeCFSuccess(w, http.StatusOK, z, nil)
}

func (t *Twin) handleDeleteZone(ctx context.Context, w http.ResponseWriter, zoneID string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}
	// Cascade delete DNS records, firewall access rules, and rulesets for this zone.
	for _, dr := range t.listDNSRecords(ctx, zoneID) {
		_, _ = t.repo.Delete(ctx, kindDNSRecord, dr.ID)
	}
	for _, ar := range t.listAccessRules(ctx, zoneID) {
		_, _ = t.repo.Delete(ctx, kindAccessRule, ar.ID)
	}
	for _, rs := range t.listRulesets(ctx, zoneID) {
		_, _ = t.repo.Delete(ctx, kindRuleset, rs.ID)
	}
	_, _ = t.repo.Delete(ctx, kindZone, zoneID)

	t.dispatchWebhookEvent(ctx, z.Account.ID, "zone.deleted", map[string]any{
		"zone_id":   z.ID,
		"zone_name": z.Name,
	})
	writeCFSuccess(w, http.StatusOK, map[string]any{"id": zoneID}, nil)
}

func (t *Twin) handlePurgeCache(ctx context.Context, w http.ResponseWriter, r *http.Request, zoneID string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}
	var body struct {
		PurgeEverything bool     `json:"purge_everything"`
		Files           []string `json:"files"`
		Tags            []string `json:"tags"`
		Hosts           []string `json:"hosts"`
		Prefixes        []string `json:"prefixes"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1012, "Invalid JSON request body")
		return
	}
	if !body.PurgeEverything && len(body.Files) == 0 && len(body.Tags) == 0 && len(body.Hosts) == 0 && len(body.Prefixes) == 0 {
		writeCFError(w, http.StatusBadRequest, 1012, `Request must contain one of "purge_everything", "files", "tags", "hosts" or "prefixes"`)
		return
	}

	ev := CachePurgeEvent{
		ID:              newCFID(),
		ZoneID:          zoneID,
		PurgeEverything: body.PurgeEverything,
		Files:           body.Files,
		Tags:            body.Tags,
		Hosts:           body.Hosts,
		Prefixes:        body.Prefixes,
		PurgedOn:        store.NowUTC(),
	}
	_ = t.repo.Put(ctx, kindCachePurge, ev.ID, ev)

	t.dispatchWebhookEvent(ctx, z.Account.ID, "zone.cache_purged", map[string]any{
		"zone_id":          z.ID,
		"zone_name":        z.Name,
		"purge_everything": body.PurgeEverything,
		"files_count":      len(body.Files),
	})
	writeCFSuccess(w, http.StatusOK, map[string]any{"id": zoneID}, nil)
}

func (t *Twin) getZone(ctx context.Context, zoneID string) (Zone, error) {
	var z Zone
	err := t.repo.Get(ctx, kindZone, zoneID, &z)
	return z, err
}

func (t *Twin) listZones(ctx context.Context) []Zone {
	recs, _ := t.repo.List(ctx, kindZone)
	out := make([]Zone, 0, len(recs))
	for _, rec := range recs {
		var z Zone
		if err := json.Unmarshal(rec.Payload, &z); err == nil {
			out = append(out, z)
		}
	}
	return out
}

// ---------- DNS Records Handlers ----------

func (t *Twin) routeDNSRecords(ctx context.Context, w http.ResponseWriter, r *http.Request, zoneID string, segs []string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}

	// /client/v4/zones/{zone_id}/dns_records
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListDNSRecords(ctx, w, r, z)
		case http.MethodPost:
			t.handleCreateDNSRecord(ctx, w, r, z)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	// /client/v4/zones/{zone_id}/dns_records/{record_id}
	if len(segs) == 1 {
		recID := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetDNSRecord(ctx, w, z, recID)
		case http.MethodPut:
			t.handleReplaceDNSRecord(ctx, w, r, z, recID)
		case http.MethodPatch:
			t.handlePatchDNSRecord(ctx, w, r, z, recID)
		case http.MethodDelete:
			t.handleDeleteDNSRecord(ctx, w, z, recID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) handleListDNSRecords(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone) {
	q := r.URL.Query()
	typeFilter := strings.ToUpper(strings.TrimSpace(q.Get("type")))
	nameFilter := strings.ToLower(strings.TrimSpace(q.Get("name")))
	contentFilter := strings.TrimSpace(q.Get("content"))
	proxiedFilter := strings.ToLower(strings.TrimSpace(q.Get("proxied")))

	records := t.listDNSRecords(ctx, z.ID)
	filtered := make([]DNSRecord, 0, len(records))
	for _, rec := range records {
		if typeFilter != "" && !strings.EqualFold(rec.Type, typeFilter) {
			continue
		}
		if nameFilter != "" && !matchesCFFilter(rec.Name, nameFilter) {
			continue
		}
		if contentFilter != "" && !matchesCFFilter(rec.Content, contentFilter) {
			continue
		}
		if proxiedFilter == "true" && !rec.Proxied {
			continue
		}
		if proxiedFilter == "false" && rec.Proxied {
			continue
		}
		filtered = append(filtered, rec)
	}

	page, perPage := parsePagination(r, 100, 5000)
	paged, info := paginateCF(filtered, page, perPage)
	writeCFSuccess(w, http.StatusOK, paged, info)
}

func (t *Twin) handleCreateDNSRecord(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone) {
	var body struct {
		Type     string   `json:"type"`
		Name     string   `json:"name"`
		Content  string   `json:"content"`
		TTL      int      `json:"ttl"`
		Proxied  bool     `json:"proxied"`
		Priority *int     `json:"priority"`
		Comment  string   `json:"comment"`
		Tags     []string `json:"tags"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: invalid JSON")
		return
	}
	recType := strings.ToUpper(strings.TrimSpace(body.Type))
	if !validDNSTypes[recType] {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: invalid record type")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: name is required")
		return
	}
	content := strings.TrimSpace(body.Content)
	if content == "" {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: content is required")
		return
	}
	name := normalizeDNSName(body.Name, z.Name)
	for _, existing := range t.listDNSRecords(ctx, z.ID) {
		if strings.EqualFold(existing.Type, recType) && strings.EqualFold(existing.Name, name) && existing.Content == content {
			writeCFError(w, http.StatusBadRequest, 81057, "Record already exists.")
			return
		}
	}

	ttl := body.TTL
	if ttl <= 0 {
		ttl = 1
	}
	proxiable := isProxiableType(recType)
	proxied := body.Proxied && proxiable

	now := store.NowUTC()
	rec := DNSRecord{
		ID:         newCFID(),
		ZoneID:     z.ID,
		ZoneName:   z.Name,
		Name:       name,
		Type:       recType,
		Content:    content,
		Proxiable:  proxiable,
		Proxied:    proxied,
		TTL:        ttl,
		Locked:     false,
		Priority:   body.Priority,
		Comment:    body.Comment,
		Tags:       nonNilStrings(body.Tags),
		Meta:       map[string]any{"auto_added": false},
		CreatedOn:  now,
		ModifiedOn: now,
	}
	if err := t.repo.Put(ctx, kindDNSRecord, rec.ID, rec); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist DNS record")
		return
	}

	t.dispatchWebhookEvent(ctx, z.Account.ID, "dns_record.created", map[string]any{
		"zone_id":   z.ID,
		"record_id": rec.ID,
		"type":      rec.Type,
		"name":      rec.Name,
		"content":   rec.Content,
	})
	writeCFSuccess(w, http.StatusOK, rec, nil)
}

func (t *Twin) handleGetDNSRecord(ctx context.Context, w http.ResponseWriter, z Zone, recID string) {
	rec, err := t.getDNSRecord(ctx, z.ID, recID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 81044, "Record does not exist.")
		return
	}
	writeCFSuccess(w, http.StatusOK, rec, nil)
}

func (t *Twin) handleReplaceDNSRecord(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone, recID string) {
	rec, err := t.getDNSRecord(ctx, z.ID, recID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 81044, "Record does not exist.")
		return
	}
	var body struct {
		Type     string   `json:"type"`
		Name     string   `json:"name"`
		Content  string   `json:"content"`
		TTL      int      `json:"ttl"`
		Proxied  bool     `json:"proxied"`
		Priority *int     `json:"priority"`
		Comment  string   `json:"comment"`
		Tags     []string `json:"tags"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: invalid JSON")
		return
	}
	recType := strings.ToUpper(strings.TrimSpace(body.Type))
	if !validDNSTypes[recType] {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: invalid record type")
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Content) == "" {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: name and content are required")
		return
	}
	ttl := body.TTL
	if ttl <= 0 {
		ttl = 1
	}
	rec.Type = recType
	rec.Name = normalizeDNSName(body.Name, z.Name)
	rec.Content = strings.TrimSpace(body.Content)
	rec.Proxiable = isProxiableType(recType)
	rec.Proxied = body.Proxied && rec.Proxiable
	rec.TTL = ttl
	rec.Priority = body.Priority
	rec.Comment = body.Comment
	rec.Tags = nonNilStrings(body.Tags)
	rec.ModifiedOn = store.NowUTC()

	if err := t.repo.Put(ctx, kindDNSRecord, rec.ID, rec); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to update DNS record")
		return
	}
	writeCFSuccess(w, http.StatusOK, rec, nil)
}

func (t *Twin) handlePatchDNSRecord(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone, recID string) {
	rec, err := t.getDNSRecord(ctx, z.ID, recID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 81044, "Record does not exist.")
		return
	}
	var body struct {
		Type     *string  `json:"type"`
		Name     *string  `json:"name"`
		Content  *string  `json:"content"`
		TTL      *int     `json:"ttl"`
		Proxied  *bool    `json:"proxied"`
		Priority *int     `json:"priority"`
		Comment  *string  `json:"comment"`
		Tags     []string `json:"tags"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: invalid JSON")
		return
	}
	if body.Type != nil {
		rt := strings.ToUpper(strings.TrimSpace(*body.Type))
		if !validDNSTypes[rt] {
			writeCFError(w, http.StatusBadRequest, 1004, "DNS Validation Error: invalid record type")
			return
		}
		rec.Type = rt
		rec.Proxiable = isProxiableType(rt)
	}
	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		rec.Name = normalizeDNSName(*body.Name, z.Name)
	}
	if body.Content != nil && strings.TrimSpace(*body.Content) != "" {
		rec.Content = strings.TrimSpace(*body.Content)
	}
	if body.TTL != nil && *body.TTL > 0 {
		rec.TTL = *body.TTL
	}
	if body.Proxied != nil {
		rec.Proxied = *body.Proxied && rec.Proxiable
	}
	if body.Priority != nil {
		rec.Priority = body.Priority
	}
	if body.Comment != nil {
		rec.Comment = *body.Comment
	}
	if body.Tags != nil {
		rec.Tags = body.Tags
	}
	rec.ModifiedOn = store.NowUTC()

	if err := t.repo.Put(ctx, kindDNSRecord, rec.ID, rec); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to update DNS record")
		return
	}
	writeCFSuccess(w, http.StatusOK, rec, nil)
}

func (t *Twin) handleDeleteDNSRecord(ctx context.Context, w http.ResponseWriter, z Zone, recID string) {
	rec, err := t.getDNSRecord(ctx, z.ID, recID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 81044, "Record does not exist.")
		return
	}
	_, _ = t.repo.Delete(ctx, kindDNSRecord, rec.ID)
	t.dispatchWebhookEvent(ctx, z.Account.ID, "dns_record.deleted", map[string]any{
		"zone_id":   z.ID,
		"record_id": rec.ID,
		"name":      rec.Name,
	})
	writeCFSuccess(w, http.StatusOK, map[string]any{"id": recID}, nil)
}

func (t *Twin) getDNSRecord(ctx context.Context, zoneID, recID string) (DNSRecord, error) {
	var rec DNSRecord
	if err := t.repo.Get(ctx, kindDNSRecord, recID, &rec); err != nil {
		return DNSRecord{}, err
	}
	if rec.ZoneID != zoneID {
		return DNSRecord{}, store.ErrNotFound
	}
	return rec, nil
}

func (t *Twin) listDNSRecords(ctx context.Context, zoneID string) []DNSRecord {
	recs, _ := t.repo.List(ctx, kindDNSRecord)
	out := make([]DNSRecord, 0, len(recs))
	for _, r := range recs {
		var dr DNSRecord
		if err := json.Unmarshal(r.Payload, &dr); err == nil && dr.ZoneID == zoneID {
			out = append(out, dr)
		}
	}
	return out
}

// ---------- Firewall IP Access Rules Handlers ----------

func (t *Twin) routeAccessRules(ctx context.Context, w http.ResponseWriter, r *http.Request, zoneID string, segs []string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}

	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListAccessRules(ctx, w, r, z)
		case http.MethodPost:
			t.handleCreateAccessRule(ctx, w, r, z)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	if len(segs) == 1 {
		ruleID := segs[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetAccessRule(ctx, w, z, ruleID)
		case http.MethodPatch:
			t.handlePatchAccessRule(ctx, w, r, z, ruleID)
		case http.MethodDelete:
			t.handleDeleteAccessRule(ctx, w, z, ruleID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) handleListAccessRules(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone) {
	q := r.URL.Query()
	modeFilter := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	targetFilter := strings.ToLower(strings.TrimSpace(q.Get("configuration.target")))
	valueFilter := strings.TrimSpace(q.Get("configuration.value"))
	notesFilter := strings.ToLower(strings.TrimSpace(q.Get("notes")))

	rules := t.listAccessRules(ctx, z.ID)
	filtered := make([]FirewallAccessRule, 0, len(rules))
	for _, rule := range rules {
		if modeFilter != "" && !strings.EqualFold(rule.Mode, modeFilter) {
			continue
		}
		if targetFilter != "" && !strings.EqualFold(rule.Configuration.Target, targetFilter) {
			continue
		}
		if valueFilter != "" && !strings.EqualFold(rule.Configuration.Value, valueFilter) {
			continue
		}
		if notesFilter != "" && !strings.Contains(strings.ToLower(rule.Notes), notesFilter) {
			continue
		}
		filtered = append(filtered, rule)
	}

	page, perPage := parsePagination(r, 20, 1000)
	paged, info := paginateCF(filtered, page, perPage)
	writeCFSuccess(w, http.StatusOK, paged, info)
}

func (t *Twin) handleCreateAccessRule(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone) {
	var body struct {
		Mode          string           `json:"mode"`
		Notes         string           `json:"notes"`
		Paused        bool             `json:"paused"`
		Configuration AccessRuleConfig `json:"configuration"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 10000, "Invalid JSON request body")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if !validAccessRuleModes[mode] {
		writeCFError(w, http.StatusBadRequest, 10000, "Invalid access rule mode: must be block, challenge, whitelist, js_challenge, or managed_challenge")
		return
	}
	target := strings.ToLower(strings.TrimSpace(body.Configuration.Target))
	if !validAccessRuleTargets[target] {
		writeCFError(w, http.StatusBadRequest, 10000, "Invalid configuration.target: must be ip, ip6, ip_range, asn, or country")
		return
	}
	val := strings.TrimSpace(body.Configuration.Value)
	if val == "" {
		writeCFError(w, http.StatusBadRequest, 10000, "configuration.value is required")
		return
	}

	now := store.NowUTC()
	rule := FirewallAccessRule{
		ID:           newCFID(),
		Paused:       body.Paused,
		Mode:         mode,
		Notes:        body.Notes,
		AllowedModes: allowedAccessRuleModes(),
		Configuration: AccessRuleConfig{
			Target: target,
			Value:  val,
		},
		Scope: AccessRuleScope{
			ID:   z.ID,
			Name: z.Name,
			Type: "zone",
		},
		CreatedOn:  now,
		ModifiedOn: now,
	}
	if err := t.repo.Put(ctx, kindAccessRule, rule.ID, rule); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist firewall access rule")
		return
	}

	t.dispatchWebhookEvent(ctx, z.Account.ID, "firewall.access_rule.created", map[string]any{
		"zone_id": z.ID,
		"rule_id": rule.ID,
		"mode":    rule.Mode,
		"target":  rule.Configuration.Target,
		"value":   rule.Configuration.Value,
	})
	writeCFSuccess(w, http.StatusOK, rule, nil)
}

func (t *Twin) handleGetAccessRule(ctx context.Context, w http.ResponseWriter, z Zone, ruleID string) {
	rule, err := t.getAccessRule(ctx, z.ID, ruleID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 10000, "Firewall access rule not found")
		return
	}
	writeCFSuccess(w, http.StatusOK, rule, nil)
}

func (t *Twin) handlePatchAccessRule(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone, ruleID string) {
	rule, err := t.getAccessRule(ctx, z.ID, ruleID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 10000, "Firewall access rule not found")
		return
	}
	var body struct {
		Mode          *string           `json:"mode"`
		Notes         *string           `json:"notes"`
		Paused        *bool             `json:"paused"`
		Configuration *AccessRuleConfig `json:"configuration"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 10000, "Invalid JSON request body")
		return
	}
	if body.Mode != nil {
		m := strings.ToLower(strings.TrimSpace(*body.Mode))
		if !validAccessRuleModes[m] {
			writeCFError(w, http.StatusBadRequest, 10000, "Invalid access rule mode")
			return
		}
		rule.Mode = m
	}
	if body.Notes != nil {
		rule.Notes = *body.Notes
	}
	if body.Paused != nil {
		rule.Paused = *body.Paused
	}
	if body.Configuration != nil {
		if body.Configuration.Target != "" {
			tgt := strings.ToLower(strings.TrimSpace(body.Configuration.Target))
			if !validAccessRuleTargets[tgt] {
				writeCFError(w, http.StatusBadRequest, 10000, "Invalid configuration.target")
				return
			}
			rule.Configuration.Target = tgt
		}
		if body.Configuration.Value != "" {
			rule.Configuration.Value = strings.TrimSpace(body.Configuration.Value)
		}
	}
	rule.ModifiedOn = store.NowUTC()

	if err := t.repo.Put(ctx, kindAccessRule, rule.ID, rule); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to update access rule")
		return
	}
	writeCFSuccess(w, http.StatusOK, rule, nil)
}

func (t *Twin) handleDeleteAccessRule(ctx context.Context, w http.ResponseWriter, z Zone, ruleID string) {
	rule, err := t.getAccessRule(ctx, z.ID, ruleID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 10000, "Firewall access rule not found")
		return
	}
	_, _ = t.repo.Delete(ctx, kindAccessRule, rule.ID)
	writeCFSuccess(w, http.StatusOK, map[string]any{"id": ruleID}, nil)
}

func (t *Twin) getAccessRule(ctx context.Context, zoneID, ruleID string) (FirewallAccessRule, error) {
	var rule FirewallAccessRule
	if err := t.repo.Get(ctx, kindAccessRule, ruleID, &rule); err != nil {
		return FirewallAccessRule{}, err
	}
	if rule.Scope.ID != zoneID {
		return FirewallAccessRule{}, store.ErrNotFound
	}
	return rule, nil
}

func (t *Twin) listAccessRules(ctx context.Context, zoneID string) []FirewallAccessRule {
	recs, _ := t.repo.List(ctx, kindAccessRule)
	out := make([]FirewallAccessRule, 0, len(recs))
	for _, r := range recs {
		var rule FirewallAccessRule
		if err := json.Unmarshal(r.Payload, &rule); err == nil && rule.Scope.ID == zoneID {
			out = append(out, rule)
		}
	}
	return out
}

// ---------- WAF Rulesets Handlers ----------

func (t *Twin) routeRulesets(ctx context.Context, w http.ResponseWriter, r *http.Request, zoneID string, segs []string) {
	z, err := t.getZone(ctx, zoneID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 7003, "Could not route to /zones/"+zoneID+", perhaps your object identifier is invalid?")
		return
	}

	// /client/v4/zones/{zone_id}/rulesets
	if len(segs) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListRulesets(ctx, w, r, z)
		case http.MethodPost:
			t.handleCreateRuleset(ctx, w, r, z)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	// /client/v4/zones/{zone_id}/rulesets/phases/{phase}/entrypoint
	if len(segs) == 3 && segs[0] == "phases" && segs[2] == "entrypoint" {
		if r.Method == http.MethodGet {
			phase := segs[1]
			for _, rs := range t.listRulesets(ctx, z.ID) {
				if rs.Phase == phase {
					writeCFSuccess(w, http.StatusOK, rs, nil)
					return
				}
			}
			writeCFError(w, http.StatusNotFound, 20217, "Could not find entrypoint ruleset for phase "+phase)
			return
		}
		writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		return
	}

	rulesetID := segs[0]

	// /client/v4/zones/{zone_id}/rulesets/{ruleset_id}
	if len(segs) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetRuleset(ctx, w, z, rulesetID)
		case http.MethodPut:
			t.handleUpdateRuleset(ctx, w, r, z, rulesetID)
		case http.MethodDelete:
			t.handleDeleteRuleset(ctx, w, z, rulesetID)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	// /client/v4/zones/{zone_id}/rulesets/{ruleset_id}/rules[/{rule_id}]
	if segs[1] == "rules" {
		t.routeRulesetRules(ctx, w, r, z, rulesetID, segs[2:])
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) handleListRulesets(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone) {
	q := r.URL.Query()
	phaseFilter := strings.TrimSpace(q.Get("phase"))
	kindFilter := strings.ToLower(strings.TrimSpace(q.Get("kind")))

	rulesets := t.listRulesets(ctx, z.ID)
	filtered := make([]Ruleset, 0, len(rulesets))
	for _, rs := range rulesets {
		if phaseFilter != "" && rs.Phase != phaseFilter {
			continue
		}
		if kindFilter != "" && !strings.EqualFold(rs.Kind, kindFilter) {
			continue
		}
		filtered = append(filtered, rs)
	}

	page, perPage := parsePagination(r, 20, 100)
	paged, info := paginateCF(filtered, page, perPage)
	writeCFSuccess(w, http.StatusOK, paged, info)
}

func (t *Twin) handleCreateRuleset(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone) {
	var body struct {
		Name        string        `json:"name"`
		Description string        `json:"description"`
		Kind        string        `json:"kind"`
		Phase       string        `json:"phase"`
		Rules       []RulesetRule `json:"rules"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 20000, "Invalid JSON request body")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeCFError(w, http.StatusBadRequest, 20000, "Ruleset name is required")
		return
	}
	phase := strings.TrimSpace(body.Phase)
	if phase == "" {
		writeCFError(w, http.StatusBadRequest, 20000, "Ruleset phase is required")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(body.Kind))
	if kind == "" {
		kind = "zone"
	}
	if !validRulesetKinds[kind] {
		writeCFError(w, http.StatusBadRequest, 20000, "Invalid ruleset kind: must be zone, custom, managed, or root")
		return
	}

	now := store.NowUTC()
	rs := Ruleset{
		ID:          newCFID(),
		ZoneID:      z.ID,
		Name:        name,
		Description: body.Description,
		Kind:        kind,
		Phase:       phase,
		Version:     "1",
		Source:      "firewall_custom",
		LastUpdated: now,
		Rules:       normalizeRulesetRules(body.Rules, now),
	}
	if err := t.repo.Put(ctx, kindRuleset, rs.ID, rs); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to persist ruleset")
		return
	}

	t.dispatchWebhookEvent(ctx, z.Account.ID, "waf.ruleset.created", map[string]any{
		"zone_id":    z.ID,
		"ruleset_id": rs.ID,
		"phase":      rs.Phase,
		"rules":      len(rs.Rules),
	})
	writeCFSuccess(w, http.StatusOK, rs, nil)
}

func (t *Twin) handleGetRuleset(ctx context.Context, w http.ResponseWriter, z Zone, rulesetID string) {
	rs, err := t.getRuleset(ctx, z.ID, rulesetID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 20217, "Ruleset not found")
		return
	}
	writeCFSuccess(w, http.StatusOK, rs, nil)
}

func (t *Twin) handleUpdateRuleset(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone, rulesetID string) {
	rs, err := t.getRuleset(ctx, z.ID, rulesetID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 20217, "Ruleset not found")
		return
	}
	var body struct {
		Name        *string       `json:"name"`
		Description *string       `json:"description"`
		Rules       []RulesetRule `json:"rules"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeCFError(w, http.StatusBadRequest, 20000, "Invalid JSON request body")
		return
	}
	now := store.NowUTC()
	if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
		rs.Name = strings.TrimSpace(*body.Name)
	}
	if body.Description != nil {
		rs.Description = *body.Description
	}
	if body.Rules != nil {
		rs.Rules = normalizeRulesetRules(body.Rules, now)
	}
	rs.Version = incrementVersion(rs.Version)
	rs.LastUpdated = now

	if err := t.repo.Put(ctx, kindRuleset, rs.ID, rs); err != nil {
		writeCFError(w, http.StatusInternalServerError, 1000, "Failed to update ruleset")
		return
	}
	t.dispatchWebhookEvent(ctx, z.Account.ID, "waf.ruleset.updated", map[string]any{
		"zone_id":    z.ID,
		"ruleset_id": rs.ID,
		"version":    rs.Version,
		"rules":      len(rs.Rules),
	})
	writeCFSuccess(w, http.StatusOK, rs, nil)
}

func (t *Twin) handleDeleteRuleset(ctx context.Context, w http.ResponseWriter, z Zone, rulesetID string) {
	rs, err := t.getRuleset(ctx, z.ID, rulesetID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 20217, "Ruleset not found")
		return
	}
	_, _ = t.repo.Delete(ctx, kindRuleset, rs.ID)
	writeCFSuccess(w, http.StatusOK, map[string]any{"id": rulesetID}, nil)
}

func (t *Twin) routeRulesetRules(ctx context.Context, w http.ResponseWriter, r *http.Request, z Zone, rulesetID string, segs []string) {
	rs, err := t.getRuleset(ctx, z.ID, rulesetID)
	if err != nil {
		writeCFError(w, http.StatusNotFound, 20217, "Ruleset not found")
		return
	}
	now := store.NowUTC()

	// POST .../rulesets/{id}/rules
	if len(segs) == 0 {
		if r.Method != http.MethodPost {
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
			return
		}
		var rule RulesetRule
		if err := saasutil.DecodeJSON(r, &rule); err != nil {
			writeCFError(w, http.StatusBadRequest, 20000, "Invalid JSON request body")
			return
		}
		if strings.TrimSpace(rule.Action) == "" || strings.TrimSpace(rule.Expression) == "" {
			writeCFError(w, http.StatusBadRequest, 20000, "Rule action and expression are required")
			return
		}
		normalized := normalizeRulesetRules([]RulesetRule{rule}, now)
		rs.Rules = append(rs.Rules, normalized[0])
		rs.Version = incrementVersion(rs.Version)
		rs.LastUpdated = now
		_ = t.repo.Put(ctx, kindRuleset, rs.ID, rs)
		writeCFSuccess(w, http.StatusOK, rs, nil)
		return
	}

	// PATCH/DELETE .../rulesets/{id}/rules/{rule_id}
	if len(segs) == 1 {
		ruleID := segs[0]
		idx := -1
		for i := range rs.Rules {
			if rs.Rules[i].ID == ruleID {
				idx = i
				break
			}
		}
		if idx < 0 {
			writeCFError(w, http.StatusNotFound, 20217, "Rule not found in ruleset")
			return
		}
		switch r.Method {
		case http.MethodPatch:
			var patch RulesetRule
			if err := saasutil.DecodeJSON(r, &patch); err != nil {
				writeCFError(w, http.StatusBadRequest, 20000, "Invalid JSON request body")
				return
			}
			existing := rs.Rules[idx]
			if patch.Action != "" {
				existing.Action = patch.Action
			}
			if patch.Expression != "" {
				existing.Expression = patch.Expression
			}
			if patch.Description != "" {
				existing.Description = patch.Description
			}
			if patch.Enabled != nil {
				existing.Enabled = patch.Enabled
			}
			if patch.ActionParameters != nil {
				existing.ActionParameters = patch.ActionParameters
			}
			existing.Version = incrementVersion(existing.Version)
			existing.LastUpdated = now
			rs.Rules[idx] = existing
			rs.Version = incrementVersion(rs.Version)
			rs.LastUpdated = now
			_ = t.repo.Put(ctx, kindRuleset, rs.ID, rs)
			writeCFSuccess(w, http.StatusOK, rs, nil)
		case http.MethodDelete:
			rs.Rules = append(rs.Rules[:idx], rs.Rules[idx+1:]...)
			rs.Version = incrementVersion(rs.Version)
			rs.LastUpdated = now
			_ = t.repo.Put(ctx, kindRuleset, rs.ID, rs)
			writeCFSuccess(w, http.StatusOK, rs, nil)
		default:
			writeCFError(w, http.StatusMethodNotAllowed, 10000, "Method not allowed")
		}
		return
	}

	writeCFError(w, http.StatusNotFound, 7000, "No route for that URI")
}

func (t *Twin) getRuleset(ctx context.Context, zoneID, rulesetID string) (Ruleset, error) {
	var rs Ruleset
	if err := t.repo.Get(ctx, kindRuleset, rulesetID, &rs); err != nil {
		return Ruleset{}, err
	}
	if rs.ZoneID != zoneID {
		return Ruleset{}, store.ErrNotFound
	}
	return rs, nil
}

func (t *Twin) listRulesets(ctx context.Context, zoneID string) []Ruleset {
	recs, _ := t.repo.List(ctx, kindRuleset)
	out := make([]Ruleset, 0, len(recs))
	for _, r := range recs {
		var rs Ruleset
		if err := json.Unmarshal(r.Payload, &rs); err == nil && rs.ZoneID == zoneID {
			out = append(out, rs)
		}
	}
	return out
}

func normalizeRulesetRules(in []RulesetRule, now string) []RulesetRule {
	if in == nil {
		return []RulesetRule{}
	}
	out := make([]RulesetRule, len(in))
	for i, r := range in {
		if r.ID == "" {
			r.ID = newCFID()
		}
		if r.Ref == "" {
			r.Ref = r.ID
		}
		if r.Version == "" {
			r.Version = "1"
		}
		if r.Enabled == nil {
			r.Enabled = boolPtr(true)
		}
		if r.LastUpdated == "" {
			r.LastUpdated = now
		}
		out[i] = r
	}
	return out
}

// matchesCFFilter supports exact case-insensitive match as well as Cloudflare's
// optional operator prefixes (contains:, starts_with:, ends_with:, exact:).
func matchesCFFilter(value, filter string) bool {
	lv := strings.ToLower(value)
	lf := strings.ToLower(filter)
	switch {
	case strings.HasPrefix(lf, "contains:"):
		return strings.Contains(lv, strings.TrimPrefix(lf, "contains:"))
	case strings.HasPrefix(lf, "starts_with:"):
		return strings.HasPrefix(lv, strings.TrimPrefix(lf, "starts_with:"))
	case strings.HasPrefix(lf, "ends_with:"):
		return strings.HasSuffix(lv, strings.TrimPrefix(lf, "ends_with:"))
	case strings.HasPrefix(lf, "exact:"):
		return lv == strings.TrimPrefix(lf, "exact:")
	default:
		return lv == lf
	}
}
