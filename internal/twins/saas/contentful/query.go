package contentful

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// extractFieldValues returns all candidate values for a named field (handling both
// localized maps like {"en-US": "Hello"} and unlocalized scalars). If wantLocale is
// non-empty and not "*", it prioritizes that locale before falling back.
func extractFieldValues(fields map[string]any, fieldName, wantLocale string) ([]any, bool) {
	if fields == nil {
		return nil, false
	}
	raw, ok := fields[fieldName]
	if !ok {
		return nil, false
	}
	m, isMap := raw.(map[string]any)
	if !isMap {
		return []any{raw}, true
	}
	// If it's a Link object or asset file object rather than a locale map.
	if _, hasSys := m["sys"]; hasSys {
		return []any{raw}, true
	}
	if _, hasURL := m["url"]; hasURL {
		return []any{raw}, true
	}
	if wantLocale != "" && wantLocale != "*" {
		if v, exists := m[wantLocale]; exists {
			return []any{v}, true
		}
		if v, exists := m[DefaultLocale]; exists {
			return []any{v}, true
		}
	}
	vals := make([]any, 0, len(m))
	for _, v := range m {
		vals = append(vals, v)
	}
	return vals, len(vals) > 0
}

// extractFieldSortValue extracts a single comparable scalar for sorting on fields.<name>.
func extractFieldSortValue(fields map[string]any, fieldName, locale string) (string, float64, bool) {
	if locale == "" || locale == "*" {
		locale = DefaultLocale
	}
	vals, ok := extractFieldValues(fields, fieldName, locale)
	if !ok || len(vals) == 0 {
		return "", 0, false
	}
	v := vals[0]
	switch x := v.(type) {
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), x, true
	case int:
		return strconv.Itoa(x), float64(x), true
	case int64:
		return strconv.FormatInt(x, 10), float64(x), true
	case string:
		if f, err := strconv.ParseFloat(x, 64); err == nil {
			return x, f, true
		}
		return x, 0, false
	default:
		return fmt.Sprint(x), 0, false
	}
}

func matchesEntryQuery(e Entry, q url.Values, surface apiSurface) bool {
	// Effective fields map for query matching: CDA queries published snapshot.
	fields := e.Fields
	if surface == surfaceCDA && e.PublishedFields != nil {
		fields = e.PublishedFields
	}
	locale := strings.TrimSpace(q.Get("locale"))

	// content_type filter
	if ct := strings.TrimSpace(q.Get("content_type")); ct != "" {
		if e.Sys.ContentType == nil || e.Sys.ContentType.Sys.ID != ct {
			return false
		}
	}

	// sys.id exact and [in] filter
	if id := strings.TrimSpace(q.Get("sys.id")); id != "" && e.Sys.ID != id {
		return false
	}
	if ids := strings.TrimSpace(q.Get("sys.id[in]")); ids != "" {
		found := false
		for _, candidate := range strings.Split(ids, ",") {
			if strings.TrimSpace(candidate) == e.Sys.ID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Full-text query parameter
	if fullText := strings.TrimSpace(q.Get("query")); fullText != "" {
		needle := strings.ToLower(fullText)
		if !anyFieldContains(fields, needle) {
			return false
		}
	}

	// fields.<name> filters (including [match], [in], [ne], [exists], [lt], [lte], [gt], [gte])
	for paramKey, paramVals := range q {
		if !strings.HasPrefix(paramKey, "fields.") || len(paramVals) == 0 {
			continue
		}
		want := paramVals[0]
		if !matchFieldParam(fields, strings.TrimPrefix(paramKey, "fields."), want, locale) {
			return false
		}
	}
	return true
}

func matchesAssetQuery(a Asset, q url.Values, surface apiSurface) bool {
	fields := a.Fields
	if surface == surfaceCDA && a.PublishedFields != nil {
		fields = a.PublishedFields
	}
	locale := strings.TrimSpace(q.Get("locale"))

	if id := strings.TrimSpace(q.Get("sys.id")); id != "" && a.Sys.ID != id {
		return false
	}
	if ids := strings.TrimSpace(q.Get("sys.id[in]")); ids != "" {
		found := false
		for _, candidate := range strings.Split(ids, ",") {
			if strings.TrimSpace(candidate) == a.Sys.ID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if mtGroup := strings.TrimSpace(q.Get("mimetype_group")); mtGroup != "" {
		if !assetMatchesMimeGroup(fields, mtGroup, locale) {
			return false
		}
	}
	if fullText := strings.TrimSpace(q.Get("query")); fullText != "" {
		if !anyFieldContains(fields, strings.ToLower(fullText)) {
			return false
		}
	}
	for paramKey, paramVals := range q {
		if !strings.HasPrefix(paramKey, "fields.") || len(paramVals) == 0 {
			continue
		}
		if !matchFieldParam(fields, strings.TrimPrefix(paramKey, "fields."), paramVals[0], locale) {
			return false
		}
	}
	return true
}

func assetMatchesMimeGroup(fields map[string]any, group, locale string) bool {
	vals, ok := extractFieldValues(fields, "file", locale)
	if !ok {
		return false
	}
	group = strings.ToLower(group)
	for _, v := range vals {
		fm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		ct, _ := fm["contentType"].(string)
		ct = strings.ToLower(ct)
		switch group {
		case "image":
			if strings.HasPrefix(ct, "image/") {
				return true
			}
		case "audio":
			if strings.HasPrefix(ct, "audio/") {
				return true
			}
		case "video":
			if strings.HasPrefix(ct, "video/") {
				return true
			}
		case "pdfdocument":
			if ct == "application/pdf" {
				return true
			}
		case "plaintext":
			if strings.HasPrefix(ct, "text/") {
				return true
			}
		default:
			if strings.Contains(ct, group) {
				return true
			}
		}
	}
	return false
}

func matchFieldParam(fields map[string]any, spec, want, defaultLocale string) bool {
	op := "eq"
	if idx := strings.Index(spec, "["); idx >= 0 && strings.HasSuffix(spec, "]") {
		op = spec[idx+1 : len(spec)-1]
		spec = spec[:idx]
	}

	// Support optional nested path or locale suffix: fields.title.en-US or fields.author.sys.id
	fieldName := spec
	subPath := []string(nil)
	locale := defaultLocale
	if strings.Contains(spec, ".") {
		parts := strings.Split(spec, ".")
		fieldName = parts[0]
		rest := parts[1:]
		// Check if second segment looks like a locale (e.g., en-US, de-DE)
		if len(rest) == 1 && (strings.Contains(rest[0], "-") || len(rest[0]) == 2) && rest[0] != "id" {
			locale = rest[0]
		} else {
			subPath = rest
		}
	}

	vals, exists := extractFieldValues(fields, fieldName, locale)
	if op == "exists" {
		wantExists := strings.EqualFold(want, "true")
		return exists == wantExists
	}
	if !exists {
		return op == "ne"
	}

	// Drill down if nested subPath like sys.id was specified.
	if len(subPath) > 0 {
		drilled := make([]any, 0, len(vals))
		for _, v := range vals {
			if dv, ok := digPath(v, subPath); ok {
				drilled = append(drilled, dv)
			}
		}
		vals = drilled
		if len(vals) == 0 {
			return op == "ne"
		}
	}

	switch op {
	case "eq":
		for _, v := range vals {
			if valueEquals(v, want) {
				return true
			}
		}
		return false
	case "ne":
		for _, v := range vals {
			if valueEquals(v, want) {
				return false
			}
		}
		return true
	case "match":
		needle := strings.ToLower(want)
		for _, v := range vals {
			if strings.Contains(strings.ToLower(fmt.Sprint(v)), needle) {
				return true
			}
		}
		return false
	case "in":
		candidates := strings.Split(want, ",")
		for _, v := range vals {
			for _, c := range candidates {
				if valueEquals(v, strings.TrimSpace(c)) {
					return true
				}
			}
		}
		return false
	case "lt", "lte", "gt", "gte":
		for _, v := range vals {
			if compareScalarOp(v, want, op) {
				return true
			}
		}
		return false
	default:
		for _, v := range vals {
			if valueEquals(v, want) {
				return true
			}
		}
		return false
	}
}

func digPath(v any, path []string) (any, bool) {
	cur := v
	for _, seg := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func valueEquals(v any, want string) bool {
	if slice, ok := v.([]any); ok {
		for _, item := range slice {
			if valueEquals(item, want) {
				return true
			}
		}
		return false
	}
	switch x := v.(type) {
	case string:
		return x == want
	case float64:
		if wf, err := strconv.ParseFloat(want, 64); err == nil {
			return x == wf
		}
		return strconv.FormatFloat(x, 'f', -1, 64) == want
	case bool:
		return strconv.FormatBool(x) == strings.ToLower(want)
	default:
		return fmt.Sprint(x) == want
	}
}

func compareScalarOp(v any, want, op string) bool {
	var leftNum float64
	var leftIsNum bool
	switch x := v.(type) {
	case float64:
		leftNum, leftIsNum = x, true
	case int:
		leftNum, leftIsNum = float64(x), true
	case int64:
		leftNum, leftIsNum = float64(x), true
	case string:
		if f, err := strconv.ParseFloat(x, 64); err == nil {
			leftNum, leftIsNum = f, true
		}
	}
	rightNum, rightErr := strconv.ParseFloat(want, 64)
	if leftIsNum && rightErr == nil {
		switch op {
		case "lt":
			return leftNum < rightNum
		case "lte":
			return leftNum <= rightNum
		case "gt":
			return leftNum > rightNum
		case "gte":
			return leftNum >= rightNum
		}
	}
	ls := fmt.Sprint(v)
	switch op {
	case "lt":
		return ls < want
	case "lte":
		return ls <= want
	case "gt":
		return ls > want
	case "gte":
		return ls >= want
	}
	return false
}

func anyFieldContains(v any, needle string) bool {
	switch x := v.(type) {
	case string:
		return strings.Contains(strings.ToLower(x), needle)
	case map[string]any:
		for _, val := range x {
			if anyFieldContains(val, needle) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if anyFieldContains(item, needle) {
				return true
			}
		}
	}
	return false
}

// sortEntries orders entries according to Contentful's `order` query parameter
// (e.g. "sys.createdAt", "-sys.updatedAt", "fields.title", "-fields.price").
func sortEntries(entries []Entry, orderParam string, surface apiSurface, locale string) {
	orderParam = strings.TrimSpace(orderParam)
	if orderParam == "" {
		return
	}
	specs := strings.Split(orderParam, ",")
	sort.SliceStable(entries, func(i, j int) bool {
		for _, rawSpec := range specs {
			spec := strings.TrimSpace(rawSpec)
			if spec == "" {
				continue
			}
			desc := false
			if strings.HasPrefix(spec, "-") {
				desc = true
				spec = strings.TrimPrefix(spec, "-")
			}
			cmp := compareEntriesByKey(entries[i], entries[j], spec, surface, locale)
			if cmp != 0 {
				if desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return false
	})
}

func compareEntriesByKey(a, b Entry, key string, surface apiSurface, locale string) int {
	switch key {
	case "sys.id":
		return strings.Compare(a.Sys.ID, b.Sys.ID)
	case "sys.createdAt":
		return strings.Compare(a.Sys.CreatedAt, b.Sys.CreatedAt)
	case "sys.updatedAt":
		return strings.Compare(a.Sys.UpdatedAt, b.Sys.UpdatedAt)
	case "sys.publishedAt":
		return strings.Compare(a.Sys.PublishedAt, b.Sys.PublishedAt)
	case "sys.firstPublishedAt":
		return strings.Compare(a.Sys.FirstPublishedAt, b.Sys.FirstPublishedAt)
	case "sys.contentType.sys.id":
		var ca, cb string
		if a.Sys.ContentType != nil {
			ca = a.Sys.ContentType.Sys.ID
		}
		if b.Sys.ContentType != nil {
			cb = b.Sys.ContentType.Sys.ID
		}
		return strings.Compare(ca, cb)
	}
	if strings.HasPrefix(key, "fields.") {
		fieldName := strings.TrimPrefix(key, "fields.")
		af, bf := a.Fields, b.Fields
		if surface == surfaceCDA {
			if a.PublishedFields != nil {
				af = a.PublishedFields
			}
			if b.PublishedFields != nil {
				bf = b.PublishedFields
			}
		}
		as, an, aNum := extractFieldSortValue(af, fieldName, locale)
		bs, bn, bNum := extractFieldSortValue(bf, fieldName, locale)
		if aNum && bNum {
			if an < bn {
				return -1
			}
			if an > bn {
				return 1
			}
			return 0
		}
		return strings.Compare(strings.ToLower(as), strings.ToLower(bs))
	}
	return 0
}

// sortAssets orders assets according to Contentful's `order` query parameter.
func sortAssets(assets []Asset, orderParam string, surface apiSurface, locale string) {
	orderParam = strings.TrimSpace(orderParam)
	if orderParam == "" {
		return
	}
	specs := strings.Split(orderParam, ",")
	sort.SliceStable(assets, func(i, j int) bool {
		for _, rawSpec := range specs {
			spec := strings.TrimSpace(rawSpec)
			if spec == "" {
				continue
			}
			desc := false
			if strings.HasPrefix(spec, "-") {
				desc = true
				spec = strings.TrimPrefix(spec, "-")
			}
			var cmp int
			switch spec {
			case "sys.id":
				cmp = strings.Compare(assets[i].Sys.ID, assets[j].Sys.ID)
			case "sys.createdAt":
				cmp = strings.Compare(assets[i].Sys.CreatedAt, assets[j].Sys.CreatedAt)
			case "sys.updatedAt":
				cmp = strings.Compare(assets[i].Sys.UpdatedAt, assets[j].Sys.UpdatedAt)
			default:
				if strings.HasPrefix(spec, "fields.") {
					fieldName := strings.TrimPrefix(spec, "fields.")
					af, bf := assets[i].Fields, assets[j].Fields
					if surface == surfaceCDA {
						if assets[i].PublishedFields != nil {
							af = assets[i].PublishedFields
						}
						if assets[j].PublishedFields != nil {
							bf = assets[j].PublishedFields
						}
					}
					as, an, aNum := extractFieldSortValue(af, fieldName, locale)
					bs, bn, bNum := extractFieldSortValue(bf, fieldName, locale)
					if aNum && bNum {
						if an < bn {
							cmp = -1
						} else if an > bn {
							cmp = 1
						}
					} else {
						cmp = strings.Compare(strings.ToLower(as), strings.ToLower(bs))
					}
				}
			}
			if cmp != 0 {
				if desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return false
	})
}

// sortContentTypes orders content types according to Contentful's `order` query parameter.
func sortContentTypes(cts []ContentType, orderParam string) {
	orderParam = strings.TrimSpace(orderParam)
	if orderParam == "" {
		return
	}
	specs := strings.Split(orderParam, ",")
	sort.SliceStable(cts, func(i, j int) bool {
		for _, rawSpec := range specs {
			spec := strings.TrimSpace(rawSpec)
			if spec == "" {
				continue
			}
			desc := false
			if strings.HasPrefix(spec, "-") {
				desc = true
				spec = strings.TrimPrefix(spec, "-")
			}
			var cmp int
			switch spec {
			case "sys.id":
				cmp = strings.Compare(cts[i].Sys.ID, cts[j].Sys.ID)
			case "sys.createdAt":
				cmp = strings.Compare(cts[i].Sys.CreatedAt, cts[j].Sys.CreatedAt)
			case "sys.updatedAt":
				cmp = strings.Compare(cts[i].Sys.UpdatedAt, cts[j].Sys.UpdatedAt)
			case "name":
				cmp = strings.Compare(strings.ToLower(cts[i].Name), strings.ToLower(cts[j].Name))
			}
			if cmp != 0 {
				if desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return false
	})
}
