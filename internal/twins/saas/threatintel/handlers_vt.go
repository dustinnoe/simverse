package threatintel

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) serveVTv3(w http.ResponseWriter, r *http.Request) {
	cred, ok := t.authenticateVT(r)
	if !ok {
		writeVTError(w, http.StatusUnauthorized, "WrongCredentialsError", "Wrong API key")
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/api/v3/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	parts := strings.Split(trimmed, "/")

	switch {
	// POST /api/v3/urls
	case len(parts) == 1 && parts[0] == "urls":
		if r.Method != http.MethodPost {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleVTSubmitURL(w, r, cred)
		return

	// GET /api/v3/ip_addresses/{ip}
	case len(parts) == 2 && parts[0] == "ip_addresses":
		if r.Method != http.MethodGet {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleVTGetIP(w, r, parts[1])
		return

	// GET /api/v3/domains/{domain}
	case len(parts) == 2 && parts[0] == "domains":
		if r.Method != http.MethodGet {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleVTGetDomain(w, r, parts[1])
		return

	// GET /api/v3/files/{hash}
	case len(parts) == 2 && parts[0] == "files":
		if r.Method != http.MethodGet {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleVTGetFile(w, r, parts[1])
		return

	// GET /api/v3/urls/{id}
	case len(parts) == 2 && parts[0] == "urls":
		if r.Method != http.MethodGet {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleVTGetURL(w, r, parts[1])
		return

	// GET /api/v3/analyses/{id}
	case len(parts) == 2 && parts[0] == "analyses":
		if r.Method != http.MethodGet {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleVTGetAnalysis(w, r, parts[1])
		return

	// GET/POST /api/v3/{collection}/{id}/comments
	case len(parts) == 3 && parts[2] == "comments":
		t.handleVTComments(w, r, parts[0], parts[1], cred)
		return

	default:
		writeVTError(w, http.StatusNotFound, "NotFoundError", "Resource not found")
	}
}

func (t *Twin) handleVTGetIP(w http.ResponseWriter, r *http.Request, rawIP string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", fmt.Sprintf("Invalid IP address %q", rawIP))
		return
	}
	ipStr := addr.Unmap().String()

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	var rec IPIndicator
	err = t.backend.Get(r.Context(), kindIP, ipStr, &rec)
	t.mu.Unlock()

	if errors.Is(err, store.ErrNotFound) {
		rec = defaultUnknownIPIndicator(addr.Unmap())
	} else if err != nil {
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	tags := rec.Tags
	if tags == nil {
		tags = []string{}
	}
	results := rec.LastAnalysisResults
	if results == nil {
		results = buildEngineResults(rec.LastAnalysisStats, "malicious")
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"type": "ip_address",
			"id":   rec.IP,
			"links": map[string]any{
				"self": t.vtBaseURL() + "/ip_addresses/" + rec.IP,
			},
			"attributes": map[string]any{
				"as_owner":               rec.ASOwner,
				"asn":                    rec.ASN,
				"continent":              rec.Continent,
				"country":                rec.CountryCode,
				"network":                rec.Network,
				"reputation":             rec.Reputation,
				"tags":                   tags,
				"last_analysis_date":     rec.LastAnalysisDate,
				"last_modification_date": rec.LastModificationDate,
				"last_analysis_stats":    rec.LastAnalysisStats,
				"last_analysis_results":  results,
				"total_votes":            rec.TotalVotes,
			},
		},
	})
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	return strings.TrimSuffix(d, ".")
}

func (t *Twin) handleVTGetDomain(w http.ResponseWriter, r *http.Request, rawDomain string) {
	dom := normalizeDomain(rawDomain)
	if dom == "" || strings.ContainsAny(dom, " /\\") {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", fmt.Sprintf("Invalid domain %q", rawDomain))
		return
	}

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	var rec DomainIndicator
	err := t.backend.Get(r.Context(), kindDomain, dom, &rec)
	t.mu.Unlock()

	if errors.Is(err, store.ErrNotFound) {
		writeVTError(w, http.StatusNotFound, "NotFoundError", fmt.Sprintf("Domain %q not found", dom))
		return
	}
	if err != nil {
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	tags := rec.Tags
	if tags == nil {
		tags = []string{}
	}
	results := rec.LastAnalysisResults
	if results == nil {
		results = buildEngineResults(rec.LastAnalysisStats, "malicious")
	}
	categories := rec.Categories
	if categories == nil {
		categories = map[string]string{}
	}
	dnsRecords := rec.LastDNSRecords
	if dnsRecords == nil {
		dnsRecords = []DNSRecord{}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"type": "domain",
			"id":   rec.Domain,
			"links": map[string]any{
				"self": t.vtBaseURL() + "/domains/" + rec.Domain,
			},
			"attributes": map[string]any{
				"registrar":              rec.Registrar,
				"reputation":             rec.Reputation,
				"tags":                   tags,
				"categories":             categories,
				"last_dns_records":       dnsRecords,
				"last_analysis_date":     rec.LastAnalysisDate,
				"last_modification_date": rec.LastModificationDate,
				"last_analysis_stats":    rec.LastAnalysisStats,
				"last_analysis_results":  results,
				"total_votes":            rec.TotalVotes,
			},
		},
	})
}

func (t *Twin) lookupFileByHashLocked(ctx context.Context, hash string) (FileIndicator, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(hash))
	if norm == "" {
		return FileIndicator{}, false, nil
	}
	var direct FileIndicator
	err := t.backend.Get(ctx, kindFile, norm, &direct)
	if err == nil {
		return direct, true, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return FileIndicator{}, false, err
	}

	// Fallback scan for SHA-1 or MD5 matches.
	recs, err := t.backend.List(ctx, kindFile)
	if err != nil {
		return FileIndicator{}, false, err
	}
	for _, rec := range recs {
		var f FileIndicator
		if err := json.Unmarshal(rec.Payload, &f); err != nil {
			continue
		}
		if strings.EqualFold(f.SHA256, norm) || strings.EqualFold(f.SHA1, norm) || strings.EqualFold(f.MD5, norm) {
			return f, true, nil
		}
	}
	return FileIndicator{}, false, nil
}

func (t *Twin) handleVTGetFile(w http.ResponseWriter, r *http.Request, rawHash string) {
	hash := strings.ToLower(strings.TrimSpace(rawHash))
	if hash == "" {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "File hash is required")
		return
	}

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	rec, found, err := t.lookupFileByHashLocked(r.Context(), hash)
	t.mu.Unlock()

	if err != nil {
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	if !found {
		writeVTError(w, http.StatusNotFound, "NotFoundError", fmt.Sprintf("File %q not found", hash))
		return
	}

	tags := rec.Tags
	if tags == nil {
		tags = []string{}
	}
	names := rec.Names
	if names == nil && rec.MeaningfulName != "" {
		names = []string{rec.MeaningfulName}
	}
	results := rec.LastAnalysisResults
	if results == nil {
		results = buildEngineResults(rec.LastAnalysisStats, "malicious")
	}

	attrs := map[string]any{
		"sha256":                 rec.SHA256,
		"sha1":                   rec.SHA1,
		"md5":                    rec.MD5,
		"meaningful_name":        rec.MeaningfulName,
		"names":                  names,
		"size":                   rec.Size,
		"type_description":       rec.TypeDescription,
		"reputation":             rec.Reputation,
		"tags":                   tags,
		"last_analysis_date":     rec.LastAnalysisDate,
		"last_modification_date": rec.LastModificationDate,
		"last_analysis_stats":    rec.LastAnalysisStats,
		"last_analysis_results":  results,
		"total_votes":            rec.TotalVotes,
	}
	if rec.PopularThreatClassification != nil {
		attrs["popular_threat_classification"] = rec.PopularThreatClassification
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"type": "file",
			"id":   rec.SHA256,
			"links": map[string]any{
				"self": t.vtBaseURL() + "/files/" + rec.SHA256,
			},
			"attributes": attrs,
		},
	})
}

func canonicalURLID(rawURL string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(rawURL))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (t *Twin) handleVTSubmitURL(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "Malformed request body")
		return
	}
	rawURL := saasutil.StringParam(params, "url")
	if rawURL == "" {
		rawURL = strings.TrimSpace(r.URL.Query().Get("url"))
	}
	parsed, err := url.Parse(rawURL)
	if rawURL == "" || err != nil || parsed.Scheme == "" || parsed.Host == "" {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "A valid URL with scheme and host is required")
		return
	}

	urlID := canonicalURLID(rawURL)
	urlHash := sha256Hex(rawURL)
	nowUnix := time.Now().UTC().Unix()

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	var rec URLIndicator
	err = t.backend.Get(r.Context(), kindURL, urlID, &rec)
	if errors.Is(err, store.ErrNotFound) {
		stats, rep, tags, label := t.inferURLVerdictLocked(r.Context(), parsed)
		rec = URLIndicator{
			ID:                   urlID,
			SHA256:               urlHash,
			URL:                  rawURL,
			LastFinalURL:         rawURL,
			Title:                parsed.Hostname(),
			TimesSubmitted:       1,
			Reputation:           rep,
			Tags:                 tags,
			LastHTTPResponseCode: 200,
			FirstSubmissionDate:  nowUnix,
			LastSubmissionDate:   nowUnix,
			LastAnalysisDate:     nowUnix,
			LastModificationDate: nowUnix,
			LastAnalysisStats:    stats,
			LastAnalysisResults:  buildEngineResults(stats, label),
			TotalVotes:           Votes{},
		}
	} else if err == nil {
		rec.TimesSubmitted++
		rec.LastSubmissionDate = nowUnix
		rec.LastAnalysisDate = nowUnix
		rec.LastModificationDate = nowUnix
	} else {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	if err := t.backend.Put(r.Context(), kindURL, rec.ID, rec); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	analysisID := fmt.Sprintf("u-%s-%d", urlHash, nowUnix)
	var existingAnalysis AnalysisRecord
	if err := t.backend.Get(r.Context(), kindAnalysis, analysisID, &existingAnalysis); err == nil {
		analysisID = fmt.Sprintf("u-%s-%d-%s", urlHash, nowUnix, saasutil.RandomID("", 4))
	}
	analysis := AnalysisRecord{
		ID:      analysisID,
		Status:  "completed",
		Date:    nowUnix,
		URLID:   rec.ID,
		URL:     rec.URL,
		Stats:   rec.LastAnalysisStats,
		Results: rec.LastAnalysisResults,
	}
	if err := t.backend.Put(r.Context(), kindAnalysis, analysis.ID, analysis); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	t.mu.Unlock()

	sev := "info"
	if rec.LastAnalysisStats.Malicious > 0 {
		sev = "warn"
	}
	t.emitTelemetry("security", sev, "virustotal",
		fmt.Sprintf("VirusTotal URL submitted: %s (malicious=%d)", rec.URL, rec.LastAnalysisStats.Malicious),
		map[string]any{
			"action":      "url_submit",
			"url":         rec.URL,
			"url_id":      rec.ID,
			"analysis_id": analysis.ID,
			"malicious":   rec.LastAnalysisStats.Malicious,
			"actor":       cred.Owner,
		},
	)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"type": "analysis",
			"id":   analysis.ID,
			"links": map[string]any{
				"self": t.vtBaseURL() + "/analyses/" + analysis.ID,
			},
		},
	})
}

func (t *Twin) inferURLVerdictLocked(ctx context.Context, parsed *url.URL) (AnalysisStats, int, []string, string) {
	host := normalizeDomain(parsed.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil {
		var ipRec IPIndicator
		if err := t.backend.Get(ctx, kindIP, addr.Unmap().String(), &ipRec); err == nil {
			if ipRec.LastAnalysisStats.Malicious > 0 || ipRec.AbuseConfidenceScore >= 50 {
				tags := append([]string(nil), ipRec.Tags...)
				return ipRec.LastAnalysisStats, ipRec.Reputation, tags, "malicious"
			}
			return ipRec.LastAnalysisStats, ipRec.Reputation, append([]string(nil), ipRec.Tags...), "clean"
		}
	} else {
		var domRec DomainIndicator
		if err := t.backend.Get(ctx, kindDomain, host, &domRec); err == nil {
			if domRec.LastAnalysisStats.Malicious > 0 {
				return domRec.LastAnalysisStats, domRec.Reputation, append([]string(nil), domRec.Tags...), "malware"
			}
			return domRec.LastAnalysisStats, domRec.Reputation, append([]string(nil), domRec.Tags...), "clean"
		}
	}

	return AnalysisStats{
		Harmless:   72,
		Malicious:  0,
		Suspicious: 0,
		Undetected: 18,
		Timeout:    0,
	}, 0, []string{}, "clean"
}

func (t *Twin) lookupURLByIDLocked(ctx context.Context, id string) (URLIndicator, bool, error) {
	norm := strings.TrimSpace(id)
	normNoPad := strings.TrimRight(norm, "=")

	for _, candidate := range []string{norm, normNoPad} {
		var rec URLIndicator
		err := t.backend.Get(ctx, kindURL, candidate, &rec)
		if err == nil {
			return rec, true, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return URLIndicator{}, false, err
		}
	}

	// Fallback: match by SHA-256 of the URL (supported by real VirusTotal v3).
	recs, err := t.backend.List(ctx, kindURL)
	if err != nil {
		return URLIndicator{}, false, err
	}
	for _, r := range recs {
		var rec URLIndicator
		if err := json.Unmarshal(r.Payload, &rec); err != nil {
			continue
		}
		if strings.EqualFold(rec.SHA256, norm) || rec.ID == normNoPad {
			return rec, true, nil
		}
	}
	return URLIndicator{}, false, nil
}

func (t *Twin) handleVTGetURL(w http.ResponseWriter, r *http.Request, urlID string) {
	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	rec, found, err := t.lookupURLByIDLocked(r.Context(), urlID)
	t.mu.Unlock()

	if err != nil {
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	if !found {
		writeVTError(w, http.StatusNotFound, "NotFoundError", fmt.Sprintf("URL %q not found", urlID))
		return
	}

	tags := rec.Tags
	if tags == nil {
		tags = []string{}
	}
	results := rec.LastAnalysisResults
	if results == nil {
		results = buildEngineResults(rec.LastAnalysisStats, "malicious")
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"type": "url",
			"id":   rec.ID,
			"links": map[string]any{
				"self": t.vtBaseURL() + "/urls/" + rec.ID,
			},
			"attributes": map[string]any{
				"url":                     rec.URL,
				"last_final_url":          rec.LastFinalURL,
				"title":                   rec.Title,
				"times_submitted":         rec.TimesSubmitted,
				"reputation":              rec.Reputation,
				"tags":                    tags,
				"last_http_response_code": rec.LastHTTPResponseCode,
				"first_submission_date":   rec.FirstSubmissionDate,
				"last_submission_date":    rec.LastSubmissionDate,
				"last_analysis_date":      rec.LastAnalysisDate,
				"last_modification_date":  rec.LastModificationDate,
				"last_analysis_stats":     rec.LastAnalysisStats,
				"last_analysis_results":   results,
				"total_votes":             rec.TotalVotes,
			},
		},
	})
}

func (t *Twin) handleVTGetAnalysis(w http.ResponseWriter, r *http.Request, analysisID string) {
	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	var rec AnalysisRecord
	err := t.backend.Get(r.Context(), kindAnalysis, strings.TrimSpace(analysisID), &rec)
	t.mu.Unlock()

	if errors.Is(err, store.ErrNotFound) {
		writeVTError(w, http.StatusNotFound, "NotFoundError", fmt.Sprintf("Analysis %q not found", analysisID))
		return
	}
	if err != nil {
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	results := rec.Results
	if results == nil {
		results = buildEngineResults(rec.Stats, "malicious")
	}
	resp := map[string]any{
		"data": map[string]any{
			"type": "analysis",
			"id":   rec.ID,
			"links": map[string]any{
				"self": t.vtBaseURL() + "/analyses/" + rec.ID,
			},
			"attributes": map[string]any{
				"date":    rec.Date,
				"status":  rec.Status,
				"stats":   rec.Stats,
				"results": results,
			},
		},
	}
	if rec.URLID != "" || rec.URL != "" {
		resp["meta"] = map[string]any{
			"url_info": map[string]any{
				"id":  rec.URLID,
				"url": rec.URL,
			},
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func isValidVTCollection(col string) bool {
	switch col {
	case "ip_addresses", "domains", "files", "urls":
		return true
	default:
		return false
	}
}

func collectionPrefix(col string) string {
	switch col {
	case "ip_addresses":
		return "i"
	case "domains":
		return "d"
	case "files":
		return "f"
	case "urls":
		return "u"
	default:
		return "c"
	}
}

func extractHashtags(text string) []string {
	seen := make(map[string]bool)
	tags := make([]string, 0)
	for _, tok := range strings.Fields(text) {
		if !strings.HasPrefix(tok, "#") || len(tok) < 2 {
			continue
		}
		tag := strings.ToLower(strings.Trim(tok[1:], ".,;:!?()[]{}\"'"))
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		tags = append(tags, tag)
	}
	return tags
}

func (t *Twin) canonicalCommentTargetLocked(ctx context.Context, collection, rawID string) (string, error) {
	switch collection {
	case "ip_addresses":
		addr, err := netip.ParseAddr(strings.TrimSpace(rawID))
		if err != nil {
			return "", fmt.Errorf("invalid IP address %q", rawID)
		}
		return addr.Unmap().String(), nil
	case "domains":
		dom := normalizeDomain(rawID)
		if dom == "" {
			return "", fmt.Errorf("invalid domain %q", rawID)
		}
		return dom, nil
	case "files":
		hash := strings.ToLower(strings.TrimSpace(rawID))
		if f, found, err := t.lookupFileByHashLocked(ctx, hash); err == nil && found {
			return f.SHA256, nil
		}
		if hash == "" {
			return "", fmt.Errorf("invalid file hash")
		}
		return hash, nil
	case "urls":
		if u, found, err := t.lookupURLByIDLocked(ctx, rawID); err == nil && found {
			return u.ID, nil
		}
		return strings.TrimRight(strings.TrimSpace(rawID), "="), nil
	default:
		return "", fmt.Errorf("unsupported collection %q", collection)
	}
}

func (t *Twin) createCommentLocked(ctx context.Context, collection, rawID, text, author string) (CommentRecord, error) {
	if !isValidVTCollection(collection) {
		return CommentRecord{}, fmt.Errorf("unsupported collection %q", collection)
	}
	resID, err := t.canonicalCommentTargetLocked(ctx, collection, rawID)
	if err != nil {
		return CommentRecord{}, err
	}
	nowUnix := time.Now().UTC().Unix()
	cid := fmt.Sprintf("%s-%s-%s", collectionPrefix(collection), resID, saasutil.RandomID("", 6))
	rec := CommentRecord{
		ID:         cid,
		Collection: collection,
		ResourceID: resID,
		Date:       nowUnix,
		Text:       text,
		HTML:       html.EscapeString(text),
		Tags:       extractHashtags(text),
		Author:     author,
		Votes:      CommentVotes{},
	}
	key := collection + ":" + resID + ":" + cid
	if err := t.backend.Put(ctx, kindComment, key, rec); err != nil {
		return CommentRecord{}, err
	}
	return rec, nil
}

func (t *Twin) commentToVTResource(c CommentRecord) map[string]any {
	tags := c.Tags
	if tags == nil {
		tags = []string{}
	}
	return map[string]any{
		"type": "comment",
		"id":   c.ID,
		"links": map[string]any{
			"self": t.vtBaseURL() + "/comments/" + c.ID,
		},
		"attributes": map[string]any{
			"date":  c.Date,
			"text":  c.Text,
			"html":  c.HTML,
			"tags":  tags,
			"votes": c.Votes,
		},
	}
}

func (t *Twin) handleVTComments(w http.ResponseWriter, r *http.Request, collection, rawID string, cred saasutil.Credential) {
	if !isValidVTCollection(collection) {
		writeVTError(w, http.StatusNotFound, "NotFoundError", fmt.Sprintf("Collection %q not found", collection))
		return
	}

	switch r.Method {
	case http.MethodGet:
		t.mu.Lock()
		if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}
		resID, err := t.canonicalCommentTargetLocked(r.Context(), collection, rawID)
		if err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", err.Error())
			return
		}
		recs, err := t.backend.List(r.Context(), kindComment)
		t.mu.Unlock()
		if err != nil {
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}

		matched := make([]CommentRecord, 0)
		for _, rec := range recs {
			var c CommentRecord
			if err := json.Unmarshal(rec.Payload, &c); err != nil {
				continue
			}
			if c.Collection == collection && c.ResourceID == resID {
				matched = append(matched, c)
			}
		}
		sort.Slice(matched, func(i, j int) bool {
			if matched[i].Date == matched[j].Date {
				return matched[i].ID > matched[j].ID
			}
			return matched[i].Date > matched[j].Date
		})

		limit := saasutil.IntQuery(r, "limit", 10, 40)
		offset := saasutil.IntQuery(r, "offset", 0, 10000)
		if cursor := strings.TrimSpace(r.URL.Query().Get("cursor")); cursor != "" {
			if v, err := strconv.Atoi(cursor); err == nil && v >= 0 {
				offset = v
			}
		}
		page, hasMore := saasutil.PaginateSlice(matched, offset, limit)
		items := make([]map[string]any, 0, len(page))
		for _, c := range page {
			items = append(items, t.commentToVTResource(c))
		}
		meta := map[string]any{
			"count": len(matched),
		}
		if hasMore {
			meta["cursor"] = strconv.Itoa(offset + len(page))
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"data": items,
			"meta": meta,
			"links": map[string]any{
				"self": fmt.Sprintf("%s/%s/%s/comments", t.vtBaseURL(), collection, resID),
			},
		})

	case http.MethodPost:
		var payload struct {
			Data struct {
				Type       string `json:"type"`
				Attributes struct {
					Text string `json:"text"`
				} `json:"attributes"`
			} `json:"data"`
			Text string `json:"text"`
		}
		if err := saasutil.DecodeJSON(r, &payload); err != nil {
			writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "Malformed JSON body")
			return
		}
		text := strings.TrimSpace(payload.Data.Attributes.Text)
		if text == "" {
			text = strings.TrimSpace(payload.Text)
		}
		if text == "" {
			writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "Comment text is required")
			return
		}

		t.mu.Lock()
		if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}
		c, err := t.createCommentLocked(r.Context(), collection, rawID, text, cred.Owner)
		t.mu.Unlock()
		if err != nil {
			writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", err.Error())
			return
		}

		t.emitTelemetry("audit", "info", "virustotal",
			fmt.Sprintf("Analyst comment added on %s/%s", c.Collection, c.ResourceID),
			map[string]any{
				"action":      "comment_create",
				"collection":  c.Collection,
				"resource_id": c.ResourceID,
				"comment_id":  c.ID,
				"tags":        c.Tags,
				"author":      c.Author,
			},
		)

		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"data": t.commentToVTResource(c),
		})

	default:
		writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
	}
}
