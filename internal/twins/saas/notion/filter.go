package notion

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// matchFilter evaluates a Notion database query filter (compound and/or, property, or timestamp) against a Page.
func matchFilter(page Page, filter map[string]any) bool {
	if len(filter) == 0 {
		return true
	}
	if andRaw, ok := filter["and"].([]any); ok {
		for _, sub := range andRaw {
			if subMap, ok := sub.(map[string]any); ok {
				if !matchFilter(page, subMap) {
					return false
				}
			}
		}
		return true
	}
	if orRaw, ok := filter["or"].([]any); ok {
		if len(orRaw) == 0 {
			return true
		}
		for _, sub := range orRaw {
			if subMap, ok := sub.(map[string]any); ok {
				if matchFilter(page, subMap) {
					return true
				}
			}
		}
		return false
	}
	if tsField, ok := filter["timestamp"].(string); ok && tsField != "" {
		return matchTimestampFilter(page, tsField, filter)
	}
	propName, _ := filter["property"].(string)
	if propName == "" {
		return true
	}
	return matchPropertyFilter(page, propName, filter)
}

func matchTimestampFilter(page Page, tsField string, filter map[string]any) bool {
	var pageTS string
	switch tsField {
	case "created_time":
		pageTS = page.CreatedTime
	case "last_edited_time":
		pageTS = page.LastEditedTime
	default:
		return false
	}
	conds, ok := filter[tsField].(map[string]any)
	if !ok {
		return true
	}
	return matchDateConditions(pageTS, conds)
}

func matchPropertyFilter(page Page, propName string, filter map[string]any) bool {
	var prop map[string]any
	if raw, ok := page.Properties[propName]; ok {
		prop, _ = raw.(map[string]any)
	}

	// Determine filter type key (any key in filter other than "property").
	var filterType string
	var conds map[string]any
	for k, v := range filter {
		if k == "property" {
			continue
		}
		if cm, ok := v.(map[string]any); ok {
			filterType = k
			conds = cm
			break
		}
	}
	if filterType == "" || len(conds) == 0 {
		return true
	}

	switch filterType {
	case "title", "rich_text":
		val := ""
		if prop != nil {
			if raw, ok := prop[filterType]; ok {
				val = plainTextFromAny(raw)
			} else if raw, ok := prop["title"]; ok {
				val = plainTextFromAny(raw)
			} else if raw, ok := prop["rich_text"]; ok {
				val = plainTextFromAny(raw)
			}
		}
		return matchTextConditions(val, conds)

	case "url", "email", "phone_number":
		val := ""
		if prop != nil {
			val, _ = prop[filterType].(string)
		}
		return matchTextConditions(val, conds)

	case "checkbox":
		val := false
		if prop != nil {
			val, _ = prop["checkbox"].(bool)
		}
		if want, ok := conds["equals"].(bool); ok && val != want {
			return false
		}
		if want, ok := conds["does_not_equal"].(bool); ok && val == want {
			return false
		}
		return true

	case "select", "status":
		val := ""
		if prop != nil {
			if opt, ok := prop[filterType].(map[string]any); ok {
				val, _ = opt["name"].(string)
			}
		}
		if want, ok := conds["equals"].(string); ok && val != want {
			return false
		}
		if want, ok := conds["does_not_equal"].(string); ok && val == want {
			return false
		}
		if want, ok := conds["is_empty"].(bool); ok && want && val != "" {
			return false
		}
		if want, ok := conds["is_not_empty"].(bool); ok && want && val == "" {
			return false
		}
		return true

	case "multi_select":
		var names []string
		if prop != nil {
			if arr, ok := prop["multi_select"].([]any); ok {
				for _, elem := range arr {
					if opt, ok := elem.(map[string]any); ok {
						if n, ok := opt["name"].(string); ok && n != "" {
							names = append(names, n)
						}
					}
				}
			}
		}
		if want, ok := conds["contains"].(string); ok && !sliceContains(names, want) {
			return false
		}
		if want, ok := conds["does_not_contain"].(string); ok && sliceContains(names, want) {
			return false
		}
		if want, ok := conds["is_empty"].(bool); ok && want && len(names) > 0 {
			return false
		}
		if want, ok := conds["is_not_empty"].(bool); ok && want && len(names) == 0 {
			return false
		}
		return true

	case "number":
		val, hasVal := extractFloat(prop, "number")
		if want, ok := conds["is_empty"].(bool); ok && want && hasVal {
			return false
		}
		if want, ok := conds["is_not_empty"].(bool); ok && want && !hasVal {
			return false
		}
		if !hasVal {
			return false
		}
		if want, ok := asFloat(conds["equals"]); ok && val != want {
			return false
		}
		if want, ok := asFloat(conds["does_not_equal"]); ok && val == want {
			return false
		}
		if want, ok := asFloat(conds["greater_than"]); ok && !(val > want) {
			return false
		}
		if want, ok := asFloat(conds["less_than"]); ok && !(val < want) {
			return false
		}
		if want, ok := asFloat(conds["greater_than_or_equal_to"]); ok && !(val >= want) {
			return false
		}
		if want, ok := asFloat(conds["less_than_or_equal_to"]); ok && !(val <= want) {
			return false
		}
		return true

	case "date", "created_time", "last_edited_time":
		val := ""
		if prop != nil {
			if filterType == "date" {
				if d, ok := prop["date"].(map[string]any); ok {
					val, _ = d["start"].(string)
				}
			} else {
				val, _ = prop[filterType].(string)
			}
		}
		return matchDateConditions(val, conds)

	case "people", "relation":
		var ids []string
		if prop != nil {
			if arr, ok := prop[filterType].([]any); ok {
				for _, elem := range arr {
					if m, ok := elem.(map[string]any); ok {
						if id, ok := m["id"].(string); ok && id != "" {
							ids = append(ids, normalizeID(id))
						}
					}
				}
			}
		}
		if want, ok := conds["contains"].(string); ok && !sliceContains(ids, normalizeID(want)) {
			return false
		}
		if want, ok := conds["does_not_contain"].(string); ok && sliceContains(ids, normalizeID(want)) {
			return false
		}
		if want, ok := conds["is_empty"].(bool); ok && want && len(ids) > 0 {
			return false
		}
		if want, ok := conds["is_not_empty"].(bool); ok && want && len(ids) == 0 {
			return false
		}
		return true

	default:
		return true
	}
}

func matchTextConditions(val string, conds map[string]any) bool {
	if want, ok := conds["equals"].(string); ok && val != want {
		return false
	}
	if want, ok := conds["does_not_equal"].(string); ok && val == want {
		return false
	}
	if want, ok := conds["contains"].(string); ok && !strings.Contains(strings.ToLower(val), strings.ToLower(want)) {
		return false
	}
	if want, ok := conds["does_not_contain"].(string); ok && strings.Contains(strings.ToLower(val), strings.ToLower(want)) {
		return false
	}
	if want, ok := conds["starts_with"].(string); ok && !strings.HasPrefix(strings.ToLower(val), strings.ToLower(want)) {
		return false
	}
	if want, ok := conds["ends_with"].(string); ok && !strings.HasSuffix(strings.ToLower(val), strings.ToLower(want)) {
		return false
	}
	if want, ok := conds["is_empty"].(bool); ok && want && strings.TrimSpace(val) != "" {
		return false
	}
	if want, ok := conds["is_not_empty"].(bool); ok && want && strings.TrimSpace(val) == "" {
		return false
	}
	return true
}

func matchDateConditions(val string, conds map[string]any) bool {
	if want, ok := conds["is_empty"].(bool); ok && want && val != "" {
		return false
	}
	if want, ok := conds["is_not_empty"].(bool); ok && want && val == "" {
		return false
	}
	if val == "" {
		// Any comparison against empty date fails.
		for _, k := range []string{"equals", "before", "after", "on_or_before", "on_or_after"} {
			if _, exists := conds[k]; exists {
				return false
			}
		}
		return true
	}
	if want, ok := conds["equals"].(string); ok && !strings.HasPrefix(val, want) && val != want {
		return false
	}
	if want, ok := conds["before"].(string); ok && !(val < want) {
		return false
	}
	if want, ok := conds["after"].(string); ok && !(val > want) {
		return false
	}
	if want, ok := conds["on_or_before"].(string); ok && !(val <= want) {
		return false
	}
	if want, ok := conds["on_or_after"].(string); ok && !(val >= want) {
		return false
	}
	return true
}

// sortPages sorts pages according to Notion database query sorts.
func sortPages(pages []Page, sorts []map[string]any) {
	if len(sorts) == 0 {
		return
	}
	sort.SliceStable(pages, func(i, j int) bool {
		for _, s := range sorts {
			dir, _ := s["direction"].(string)
			desc := strings.EqualFold(dir, "descending")
			var cmp int
			if ts, ok := s["timestamp"].(string); ok && ts != "" {
				var a, b string
				if ts == "created_time" {
					a, b = pages[i].CreatedTime, pages[j].CreatedTime
				} else {
					a, b = pages[i].LastEditedTime, pages[j].LastEditedTime
				}
				cmp = strings.Compare(a, b)
			} else if propName, ok := s["property"].(string); ok && propName != "" {
				cmp = comparePageProperty(pages[i], pages[j], propName)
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

func comparePageProperty(a, b Page, propName string) int {
	pa, _ := a.Properties[propName].(map[string]any)
	pb, _ := b.Properties[propName].(map[string]any)

	// Numeric comparison if both are numbers.
	na, okA := extractFloat(pa, "number")
	nb, okB := extractFloat(pb, "number")
	if okA && okB {
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		default:
			return 0
		}
	}

	// Checkbox comparison.
	if pa != nil && pb != nil && inferPropertyType(pa) == "checkbox" {
		ba, _ := pa["checkbox"].(bool)
		bb, _ := pb["checkbox"].(bool)
		switch {
		case !ba && bb:
			return -1
		case ba && !bb:
			return 1
		default:
			return 0
		}
	}

	sa := strings.ToLower(extractPropertySortString(pa))
	sb := strings.ToLower(extractPropertySortString(pb))
	return strings.Compare(sa, sb)
}

func extractPropertySortString(prop map[string]any) string {
	if prop == nil {
		return ""
	}
	ptype := inferPropertyType(prop)
	switch ptype {
	case "title":
		return plainTextFromAny(prop["title"])
	case "rich_text":
		return plainTextFromAny(prop["rich_text"])
	case "select", "status":
		if opt, ok := prop[ptype].(map[string]any); ok {
			s, _ := opt["name"].(string)
			return s
		}
	case "date":
		if d, ok := prop["date"].(map[string]any); ok {
			s, _ := d["start"].(string)
			return s
		}
	case "url", "email", "phone_number", "created_time", "last_edited_time":
		s, _ := prop[ptype].(string)
		return s
	case "number":
		if v, ok := extractFloat(prop, "number"); ok {
			return fmt.Sprintf("%020.6f", v)
		}
	case "checkbox":
		if b, ok := prop["checkbox"].(bool); ok && b {
			return "1"
		}
		return "0"
	}
	return ""
}

func extractFloat(prop map[string]any, key string) (float64, bool) {
	if prop == nil {
		return 0, false
	}
	return asFloat(prop[key])
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func sliceContains(items []string, want string) bool {
	for _, it := range items {
		if it == want {
			return true
		}
	}
	return false
}

// paginateByCursor slices a list using a Notion-style start_cursor (either matching an item ID or a numeric offset).
func paginateByCursor[T any](items []T, idOf func(T) string, startCursor string, pageSize int) ([]T, *string, bool) {
	if pageSize <= 0 {
		pageSize = 100
	}
	if pageSize > 100 {
		pageSize = 100
	}

	offset := 0
	startCursor = strings.TrimSpace(startCursor)
	if startCursor != "" {
		found := false
		normCursor := normalizeID(startCursor)
		if idOf != nil {
			for i, item := range items {
				if idOf(item) == normCursor || idOf(item) == startCursor {
					offset = i
					found = true
					break
				}
			}
		}
		if !found {
			if idx, err := strconv.Atoi(startCursor); err == nil && idx >= 0 {
				offset = idx
			} else {
				return []T{}, nil, false
			}
		}
	}

	if offset >= len(items) {
		return []T{}, nil, false
	}
	end := offset + pageSize
	hasMore := end < len(items)
	if end > len(items) {
		end = len(items)
	}
	page := items[offset:end]
	var nextCursor *string
	if hasMore {
		var nc string
		if idOf != nil && idOf(items[end]) != "" {
			nc = idOf(items[end])
		} else {
			nc = strconv.Itoa(end)
		}
		nextCursor = &nc
	}
	return page, nextCursor, hasMore
}
