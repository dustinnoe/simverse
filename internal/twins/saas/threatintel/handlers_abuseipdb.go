package threatintel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) serveAbuseIPDBv2(w http.ResponseWriter, r *http.Request) {
	cred, ok := t.authenticateAbuseIPDB(r)
	if !ok {
		writeAbuseError(w, http.StatusUnauthorized, "Authentication failed. Your API key is either missing, incorrect, or revoked.")
		return
	}

	path := strings.TrimSuffix(r.URL.Path, "/")
	switch path {
	case "/api/v2/check":
		if r.Method != http.MethodGet {
			writeAbuseError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleAbuseCheck(w, r)
	case "/api/v2/report":
		if r.Method != http.MethodPost {
			writeAbuseError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleAbuseReport(w, r, cred)
	case "/api/v2/blacklist":
		if r.Method != http.MethodGet {
			writeAbuseError(w, http.StatusMethodNotAllowed, "Method not allowed.")
			return
		}
		t.handleAbuseBlacklist(w, r)
	default:
		writeAbuseError(w, http.StatusNotFound, "Endpoint not found.")
	}
}

func (t *Twin) handleAbuseCheck(w http.ResponseWriter, r *http.Request) {
	rawIP := strings.TrimSpace(r.URL.Query().Get("ipAddress"))
	addr, err := netip.ParseAddr(rawIP)
	if rawIP == "" || err != nil {
		writeAbuseError(w, http.StatusUnprocessableEntity, "The ip address must be a valid IPv4 or IPv6 address (e.g. 8.8.8.8 or 2001:4860:4860::8888).")
		return
	}
	ipStr := addr.Unmap().String()

	if maxAgeRaw := strings.TrimSpace(r.URL.Query().Get("maxAgeInDays")); maxAgeRaw != "" {
		v, err := strconv.Atoi(maxAgeRaw)
		if err != nil || v < 1 || v > 365 {
			writeAbuseError(w, http.StatusUnprocessableEntity, "The max age in days must be between 1 and 365.")
			return
		}
	}

	_, verbose := r.URL.Query()["verbose"]

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var rec IPIndicator
	err = t.backend.Get(r.Context(), kindIP, ipStr, &rec)
	t.mu.Unlock()

	if errors.Is(err, store.ErrNotFound) {
		rec = defaultUnknownIPIndicator(addr.Unmap())
	} else if err != nil {
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}

	hostnames := rec.Hostnames
	if hostnames == nil {
		hostnames = []string{}
	}
	var lastReported any
	if rec.LastReportedAt != "" {
		lastReported = rec.LastReportedAt
	}

	data := map[string]any{
		"ipAddress":            rec.IP,
		"isPublic":             rec.IsPublic,
		"ipVersion":            rec.IPVersion,
		"isWhitelisted":        rec.IsWhitelisted,
		"abuseConfidenceScore": rec.AbuseConfidenceScore,
		"countryCode":          rec.CountryCode,
		"usageType":            rec.UsageType,
		"isp":                  rec.ISP,
		"domain":               rec.Domain,
		"hostnames":            hostnames,
		"isTor":                rec.IsTor,
		"totalReports":         rec.TotalReports,
		"numDistinctUsers":     rec.NumDistinctUsers,
		"lastReportedAt":       lastReported,
	}
	if verbose {
		reports := rec.Reports
		if reports == nil {
			reports = []AbuseReport{}
		}
		data["countryName"] = rec.CountryName
		data["reports"] = reports
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": data,
	})
}

func parseAbuseCategories(params map[string]any, queryVals string) ([]int, error) {
	seen := make(map[int]bool)
	out := make([]int, 0)
	addInt := func(n int) error {
		if n < 1 || n > 23 {
			return fmt.Errorf("category %d out of range (1..23)", n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
		return nil
	}
	addCSV := func(s string) error {
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			n, err := strconv.Atoi(tok)
			if err != nil {
				return fmt.Errorf("invalid category %q", tok)
			}
			if err := addInt(n); err != nil {
				return err
			}
		}
		return nil
	}

	if raw, ok := params["categories"]; ok && raw != nil {
		switch v := raw.(type) {
		case string:
			if err := addCSV(v); err != nil {
				return nil, err
			}
		case []any:
			for _, elem := range v {
				switch x := elem.(type) {
				case float64:
					if err := addInt(int(x)); err != nil {
						return nil, err
					}
				case int:
					if err := addInt(x); err != nil {
						return nil, err
					}
				case string:
					if err := addCSV(x); err != nil {
						return nil, err
					}
				default:
					return nil, fmt.Errorf("invalid category element %v", elem)
				}
			}
		case []string:
			for _, s := range v {
				if err := addCSV(s); err != nil {
					return nil, err
				}
			}
		case float64:
			if err := addInt(int(v)); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported categories format")
		}
	}
	if len(out) == 0 && strings.TrimSpace(queryVals) != "" {
		if err := addCSV(queryVals); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one abuse category is required")
	}
	sort.Ints(out)
	return out, nil
}

func (t *Twin) handleAbuseReport(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeAbuseError(w, http.StatusBadRequest, "Malformed report request body.")
		return
	}
	rawIP := saasutil.StringParam(params, "ip")
	if rawIP == "" {
		rawIP = strings.TrimSpace(r.URL.Query().Get("ip"))
	}
	addr, err := netip.ParseAddr(rawIP)
	if rawIP == "" || err != nil {
		writeAbuseError(w, http.StatusUnprocessableEntity, "The ip must be a valid IPv4 or IPv6 address.")
		return
	}
	ipStr := addr.Unmap().String()

	categories, err := parseAbuseCategories(params, r.URL.Query().Get("categories"))
	if err != nil {
		writeAbuseError(w, http.StatusUnprocessableEntity, "The categories field is invalid: "+err.Error())
		return
	}

	comment := saasutil.StringParam(params, "comment")
	if comment == "" {
		comment = strings.TrimSpace(r.URL.Query().Get("comment"))
	}

	nowStr := store.NowUTC()

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var rec IPIndicator
	err = t.backend.Get(r.Context(), kindIP, ipStr, &rec)
	if errors.Is(err, store.ErrNotFound) {
		rec = defaultUnknownIPIndicator(addr.Unmap())
	} else if err != nil {
		t.mu.Unlock()
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}

	rec.TotalReports++
	rec.NumDistinctUsers++
	if rec.AbuseConfidenceScore == 0 {
		rec.AbuseConfidenceScore = 25
	} else if rec.AbuseConfidenceScore < 100 {
		rec.AbuseConfidenceScore += 10
		if rec.AbuseConfidenceScore > 100 {
			rec.AbuseConfidenceScore = 100
		}
	}
	rec.IsWhitelisted = false
	rec.LastReportedAt = nowStr
	report := AbuseReport{
		ReportedAt:          nowStr,
		Comment:             comment,
		Categories:          categories,
		ReporterID:          1000 + rec.TotalReports,
		ReporterCountryCode: "US",
		ReporterCountryName: "United States of America",
	}
	rec.Reports = append([]AbuseReport{report}, rec.Reports...)
	rec.LastAnalysisStats.Malicious++
	if rec.Reputation > -100 {
		rec.Reputation -= 5
		if rec.Reputation < -100 {
			rec.Reputation = -100
		}
	}
	rec.LastAnalysisResults = buildEngineResults(rec.LastAnalysisStats, "malicious")

	if err := t.backend.Put(r.Context(), kindIP, rec.IP, rec); err != nil {
		t.mu.Unlock()
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}
	score := rec.AbuseConfidenceScore
	totalReports := rec.TotalReports
	t.mu.Unlock()

	t.emitTelemetry("security", "warn", "abuseipdb",
		fmt.Sprintf("AbuseIPDB report recorded for %s (confidence=%d, total_reports=%d)", ipStr, score, totalReports),
		map[string]any{
			"action":                 "abuse_report",
			"ip":                     ipStr,
			"categories":             categories,
			"comment":                comment,
			"abuse_confidence_score": score,
			"total_reports":          totalReports,
			"reporter":               cred.Owner,
		},
	)

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"ipAddress":            ipStr,
			"abuseConfidenceScore": score,
		},
	})
}

func (t *Twin) handleAbuseBlacklist(w http.ResponseWriter, r *http.Request) {
	confMin := 75
	if rawMin := strings.TrimSpace(r.URL.Query().Get("confidenceMinimum")); rawMin != "" {
		v, err := strconv.Atoi(rawMin)
		if err != nil || v < 0 || v > 100 {
			writeAbuseError(w, http.StatusUnprocessableEntity, "The confidence minimum must be an integer between 0 and 100.")
			return
		}
		confMin = v
	}
	limit := saasutil.IntQuery(r, "limit", 10000, 100000)

	t.mu.Lock()
	if err := t.ensureBootstrappedLocked(r.Context()); err != nil {
		t.mu.Unlock()
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}
	recs, err := t.backend.List(r.Context(), kindIP)
	t.mu.Unlock()
	if err != nil {
		writeAbuseError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ips := make([]IPIndicator, 0, len(recs))
	for _, rec := range recs {
		var ip IPIndicator
		if err := json.Unmarshal(rec.Payload, &ip); err != nil {
			continue
		}
		if ip.AbuseConfidenceScore >= confMin {
			ips = append(ips, ip)
		}
	}
	sort.Slice(ips, func(i, j int) bool {
		if ips[i].AbuseConfidenceScore == ips[j].AbuseConfidenceScore {
			return ips[i].IP < ips[j].IP
		}
		return ips[i].AbuseConfidenceScore > ips[j].AbuseConfidenceScore
	})
	if len(ips) > limit {
		ips = ips[:limit]
	}

	entries := make([]map[string]any, 0, len(ips))
	for _, ip := range ips {
		var lastReported any
		if ip.LastReportedAt != "" {
			lastReported = ip.LastReportedAt
		}
		entries = append(entries, map[string]any{
			"ipAddress":            ip.IP,
			"countryCode":          ip.CountryCode,
			"abuseConfidenceScore": ip.AbuseConfidenceScore,
			"lastReportedAt":       lastReported,
		})
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"meta": map[string]any{
			"generatedAt": store.NowUTC(),
		},
		"data": entries,
	})
}
