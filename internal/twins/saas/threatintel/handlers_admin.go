package threatintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) serveAdminAPI(w http.ResponseWriter, r *http.Request) {
	cred, ok := t.authenticateAny(r)
	if !ok {
		writeVTError(w, http.StatusUnauthorized, "WrongCredentialsError", "Missing or invalid API key")
		return
	}

	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "/api/v1/indicators" {
		switch r.Method {
		case http.MethodGet:
			t.handleListIndicators(w, r)
		case http.MethodPost:
			t.handleUpsertIndicator(w, r, cred)
		default:
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
		}
		return
	}

	if strings.HasPrefix(path, "/api/v1/indicators/") {
		rest := strings.TrimPrefix(path, "/api/v1/indicators/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			writeVTError(w, http.StatusNotFound, "NotFoundError", "Indicator path must be /api/v1/indicators/{type}/{id}")
			return
		}
		if r.Method != http.MethodDelete {
			writeVTError(w, http.StatusMethodNotAllowed, "MethodNotAllowedError", "Method not allowed")
			return
		}
		t.handleDeleteIndicator(w, r, parts[0], parts[1], cred)
		return
	}

	writeVTError(w, http.StatusNotFound, "NotFoundError", "Endpoint not found")
}

func (t *Twin) handleListIndicators(w http.ResponseWriter, r *http.Request) {
	filterType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}

	resp := map[string]any{}
	want := func(kind string) bool {
		return filterType == "" || filterType == kind
	}

	if want("ip") || want("ip_address") {
		recs, err := t.backend.List(r.Context(), kindIP)
		if err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}
		ips := make([]IPIndicator, 0, len(recs))
		for _, rec := range recs {
			var v IPIndicator
			if json.Unmarshal(rec.Payload, &v) == nil {
				ips = append(ips, v)
			}
		}
		resp["ips"] = ips
	}
	if want("domain") {
		recs, err := t.backend.List(r.Context(), kindDomain)
		if err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}
		doms := make([]DomainIndicator, 0, len(recs))
		for _, rec := range recs {
			var v DomainIndicator
			if json.Unmarshal(rec.Payload, &v) == nil {
				doms = append(doms, v)
			}
		}
		resp["domains"] = doms
	}
	if want("file") || want("hash") {
		recs, err := t.backend.List(r.Context(), kindFile)
		if err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}
		files := make([]FileIndicator, 0, len(recs))
		for _, rec := range recs {
			var v FileIndicator
			if json.Unmarshal(rec.Payload, &v) == nil {
				files = append(files, v)
			}
		}
		resp["files"] = files
	}
	if want("url") {
		recs, err := t.backend.List(r.Context(), kindURL)
		if err != nil {
			t.mu.Unlock()
			writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
			return
		}
		urls := make([]URLIndicator, 0, len(recs))
		for _, rec := range recs {
			var v URLIndicator
			if json.Unmarshal(rec.Payload, &v) == nil {
				urls = append(urls, v)
			}
		}
		resp["urls"] = urls
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleUpsertIndicator(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	var req UpsertIndicatorRequest
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "Malformed JSON body")
		return
	}

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	normType, id, storedObj, err := t.upsertIndicatorLocked(r.Context(), req)
	t.mu.Unlock()
	if err != nil {
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "threatintel",
		fmt.Sprintf("Upserted %s threat indicator %s", normType, id),
		map[string]any{
			"action": "indicator_upsert",
			"type":   normType,
			"id":     id,
			"tags":   req.Tags,
			"actor":  cred.Owner,
		},
	)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"type":      normType,
		"id":        id,
		"indicator": storedObj,
	})
}

func (t *Twin) handleDeleteIndicator(w http.ResponseWriter, r *http.Request, rawType, rawID string, cred saasutil.Credential) {
	var kind, key string
	switch strings.ToLower(strings.TrimSpace(rawType)) {
	case "ip", "ip_address", "ip_addresses":
		addr, err := netip.ParseAddr(strings.TrimSpace(rawID))
		if err != nil {
			writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", "Invalid IP address")
			return
		}
		kind = kindIP
		key = addr.Unmap().String()
	case "domain", "domains":
		kind = kindDomain
		key = normalizeDomain(rawID)
	case "file", "files", "hash":
		kind = kindFile
		key = strings.ToLower(strings.TrimSpace(rawID))
	case "url", "urls":
		kind = kindURL
		key = strings.TrimRight(strings.TrimSpace(rawID), "=")
	default:
		writeVTError(w, http.StatusBadRequest, "InvalidArgumentError", fmt.Sprintf("Unsupported indicator type %q", rawType))
		return
	}

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	deleted, err := t.backend.Delete(r.Context(), kind, key)
	t.mu.Unlock()
	if err != nil {
		writeVTError(w, http.StatusInternalServerError, "ServerError", err.Error())
		return
	}
	if !deleted {
		writeVTError(w, http.StatusNotFound, "NotFoundError", fmt.Sprintf("Indicator %s/%s not found", kind, key))
		return
	}

	t.emitTelemetry("audit", "info", "threatintel",
		fmt.Sprintf("Deleted %s threat indicator %s", kind, key),
		map[string]any{
			"action": "indicator_delete",
			"type":   kind,
			"id":     key,
			"actor":  cred.Owner,
		},
	)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":  "deleted",
		"type":    kind,
		"id":      key,
		"deleted": true,
	})
}

func resolveStatsAndRep(req UpsertIndicatorRequest, baseStats AnalysisStats, baseRep int) (AnalysisStats, int) {
	stats := baseStats
	rep := baseRep

	switch strings.ToLower(strings.TrimSpace(req.Verdict)) {
	case "malicious":
		if req.Malicious == nil && stats.Malicious == 0 {
			stats = AnalysisStats{Malicious: 35, Suspicious: 4, Harmless: 30, Undetected: 21}
		}
		if req.Reputation == nil && rep == 0 {
			rep = -80
		}
	case "suspicious":
		if req.Suspicious == nil && stats.Suspicious == 0 {
			stats = AnalysisStats{Malicious: 3, Suspicious: 12, Harmless: 45, Undetected: 30}
		}
		if req.Reputation == nil && rep == 0 {
			rep = -25
		}
	case "clean", "benign", "harmless":
		if req.Harmless == nil && stats.Harmless == 0 {
			stats = AnalysisStats{Malicious: 0, Suspicious: 0, Harmless: 72, Undetected: 18}
		}
		if req.Reputation == nil && rep == 0 {
			rep = 75
		}
	}

	if req.Malicious != nil {
		stats.Malicious = *req.Malicious
	}
	if req.Suspicious != nil {
		stats.Suspicious = *req.Suspicious
	}
	if req.Harmless != nil {
		stats.Harmless = *req.Harmless
	}
	if req.Undetected != nil {
		stats.Undetected = *req.Undetected
	}
	if req.Timeout != nil {
		stats.Timeout = *req.Timeout
	}
	if req.Reputation != nil {
		rep = *req.Reputation
	}
	return stats, rep
}

func (t *Twin) upsertIndicatorLocked(ctx context.Context, req UpsertIndicatorRequest) (string, string, any, error) {
	val := strings.TrimSpace(req.Value)
	if val == "" {
		val = strings.TrimSpace(req.ID)
	}
	if val == "" {
		val = strings.TrimSpace(req.Indicator)
	}

	typ := strings.ToLower(strings.TrimSpace(req.Type))
	nowUnix := time.Now().UTC().Unix()
	nowStr := store.NowUTC()

	switch typ {
	case "ip", "ip_address":
		addr, err := netip.ParseAddr(val)
		if err != nil {
			return "", "", nil, fmt.Errorf("invalid IP address %q", val)
		}
		ipStr := addr.Unmap().String()

		var rec IPIndicator
		err = t.backend.Get(ctx, kindIP, ipStr, &rec)
		if errors.Is(err, store.ErrNotFound) {
			rec = defaultUnknownIPIndicator(addr.Unmap())
		} else if err != nil {
			return "", "", nil, err
		}

		rec.LastAnalysisStats, rec.Reputation = resolveStatsAndRep(req, rec.LastAnalysisStats, rec.Reputation)
		if req.Tags != nil {
			rec.Tags = append([]string(nil), req.Tags...)
		}
		if req.AbuseConfidenceScore != nil {
			score := *req.AbuseConfidenceScore
			if score < 0 {
				score = 0
			}
			if score > 100 {
				score = 100
			}
			rec.AbuseConfidenceScore = score
		} else if strings.EqualFold(req.Verdict, "malicious") && rec.AbuseConfidenceScore == 0 {
			rec.AbuseConfidenceScore = 90
		}
		if req.TotalReports != nil {
			rec.TotalReports = *req.TotalReports
		} else if rec.AbuseConfidenceScore > 0 && rec.TotalReports == 0 {
			rec.TotalReports = 10
		}
		if req.NumDistinctUsers != nil {
			rec.NumDistinctUsers = *req.NumDistinctUsers
		} else if rec.TotalReports > 0 && rec.NumDistinctUsers == 0 {
			rec.NumDistinctUsers = min(rec.TotalReports, 5)
		}
		if rec.TotalReports > 0 && rec.LastReportedAt == "" {
			rec.LastReportedAt = nowStr
		}
		if req.IsWhitelisted != nil {
			rec.IsWhitelisted = *req.IsWhitelisted
		}
		if req.IsTor != nil {
			rec.IsTor = *req.IsTor
		}
		if req.CountryCode != "" {
			rec.CountryCode = strings.ToUpper(strings.TrimSpace(req.CountryCode))
		}
		if req.CountryName != "" {
			rec.CountryName = strings.TrimSpace(req.CountryName)
		}
		if req.Continent != "" {
			rec.Continent = strings.ToUpper(strings.TrimSpace(req.Continent))
		}
		if req.UsageType != "" {
			rec.UsageType = strings.TrimSpace(req.UsageType)
		}
		if req.ISP != "" {
			rec.ISP = strings.TrimSpace(req.ISP)
		}
		if req.Domain != "" {
			rec.Domain = normalizeDomain(req.Domain)
		}
		if req.Hostnames != nil {
			rec.Hostnames = append([]string(nil), req.Hostnames...)
		}
		if req.ASN > 0 {
			rec.ASN = req.ASN
		}
		if req.ASOwner != "" {
			rec.ASOwner = strings.TrimSpace(req.ASOwner)
		}
		if req.Network != "" {
			rec.Network = strings.TrimSpace(req.Network)
		}
		rec.LastAnalysisDate = nowUnix
		rec.LastModificationDate = nowUnix
		rec.LastAnalysisResults = buildEngineResults(rec.LastAnalysisStats, "malicious")

		if err := t.backend.Put(ctx, kindIP, rec.IP, rec); err != nil {
			return "", "", nil, err
		}
		return "ip", rec.IP, rec, nil

	case "domain":
		dom := normalizeDomain(val)
		if dom == "" || strings.ContainsAny(dom, " /\\") {
			return "", "", nil, fmt.Errorf("invalid domain %q", val)
		}
		var rec DomainIndicator
		err := t.backend.Get(ctx, kindDomain, dom, &rec)
		if errors.Is(err, store.ErrNotFound) {
			rec = DomainIndicator{
				Domain:    dom,
				Registrar: "Simverse Registry",
				Tags:      []string{},
			}
		} else if err != nil {
			return "", "", nil, err
		}

		rec.LastAnalysisStats, rec.Reputation = resolveStatsAndRep(req, rec.LastAnalysisStats, rec.Reputation)
		if req.Tags != nil {
			rec.Tags = append([]string(nil), req.Tags...)
		}
		if req.Registrar != "" {
			rec.Registrar = strings.TrimSpace(req.Registrar)
		}
		if req.Categories != nil {
			rec.Categories = req.Categories
		}
		if req.DNSRecords != nil {
			rec.LastDNSRecords = req.DNSRecords
		}
		rec.LastAnalysisDate = nowUnix
		rec.LastModificationDate = nowUnix
		rec.LastAnalysisResults = buildEngineResults(rec.LastAnalysisStats, "malware")

		if err := t.backend.Put(ctx, kindDomain, rec.Domain, rec); err != nil {
			return "", "", nil, err
		}
		return "domain", rec.Domain, rec, nil

	case "file", "hash":
		sha := strings.ToLower(strings.TrimSpace(req.SHA256))
		if sha == "" {
			sha = strings.ToLower(val)
		}
		if sha == "" {
			return "", "", nil, fmt.Errorf("file hash (value or sha256) is required")
		}
		var rec FileIndicator
		err := t.backend.Get(ctx, kindFile, sha, &rec)
		if errors.Is(err, store.ErrNotFound) {
			rec = FileIndicator{
				SHA256:          sha,
				TypeDescription: "Binary",
				Tags:            []string{},
			}
		} else if err != nil {
			return "", "", nil, err
		}

		rec.LastAnalysisStats, rec.Reputation = resolveStatsAndRep(req, rec.LastAnalysisStats, rec.Reputation)
		if req.SHA1 != "" {
			rec.SHA1 = strings.ToLower(strings.TrimSpace(req.SHA1))
		}
		if req.MD5 != "" {
			rec.MD5 = strings.ToLower(strings.TrimSpace(req.MD5))
		}
		if req.MeaningfulName != "" {
			rec.MeaningfulName = strings.TrimSpace(req.MeaningfulName)
		}
		if req.Names != nil {
			rec.Names = append([]string(nil), req.Names...)
		} else if rec.MeaningfulName != "" && len(rec.Names) == 0 {
			rec.Names = []string{rec.MeaningfulName}
		}
		if req.Size > 0 {
			rec.Size = req.Size
		}
		if req.TypeDescription != "" {
			rec.TypeDescription = strings.TrimSpace(req.TypeDescription)
		}
		if req.Tags != nil {
			rec.Tags = append([]string(nil), req.Tags...)
		}
		if req.ThreatLabel != "" {
			rec.PopularThreatClassification = &ThreatClassification{
				SuggestedThreatLabel: strings.TrimSpace(req.ThreatLabel),
			}
		}
		rec.LastAnalysisDate = nowUnix
		rec.LastModificationDate = nowUnix
		rec.LastAnalysisResults = buildEngineResults(rec.LastAnalysisStats, "Trojan.Generic")

		if err := t.backend.Put(ctx, kindFile, rec.SHA256, rec); err != nil {
			return "", "", nil, err
		}
		return "file", rec.SHA256, rec, nil

	case "url":
		parsed, err := url.Parse(val)
		if val == "" || err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return "", "", nil, fmt.Errorf("invalid URL %q", val)
		}
		uid := canonicalURLID(val)
		var rec URLIndicator
		err = t.backend.Get(ctx, kindURL, uid, &rec)
		if errors.Is(err, store.ErrNotFound) {
			rec = URLIndicator{
				ID:                   uid,
				SHA256:               sha256Hex(val),
				URL:                  val,
				LastFinalURL:         val,
				Title:                parsed.Hostname(),
				TimesSubmitted:       1,
				LastHTTPResponseCode: 200,
				FirstSubmissionDate:  nowUnix,
				LastSubmissionDate:   nowUnix,
				Tags:                 []string{},
			}
		} else if err != nil {
			return "", "", nil, err
		}

		rec.LastAnalysisStats, rec.Reputation = resolveStatsAndRep(req, rec.LastAnalysisStats, rec.Reputation)
		if req.Tags != nil {
			rec.Tags = append([]string(nil), req.Tags...)
		}
		if req.Title != "" {
			rec.Title = strings.TrimSpace(req.Title)
		}
		rec.LastAnalysisDate = nowUnix
		rec.LastModificationDate = nowUnix
		rec.LastAnalysisResults = buildEngineResults(rec.LastAnalysisStats, "malicious")

		if err := t.backend.Put(ctx, kindURL, rec.ID, rec); err != nil {
			return "", "", nil, err
		}
		return "url", rec.ID, rec, nil

	default:
		return "", "", nil, fmt.Errorf("type must be one of ip, domain, file, url (got %q)", req.Type)
	}
}
