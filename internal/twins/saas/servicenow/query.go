package servicenow

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type queryPredicate struct {
	orWithPrev bool
	field      string
	op         string // "=", "!=", "LIKE", "STARTSWITH", "ENDSWITH", "IN", "NOT IN", "ISEMPTY", "ISNOTEMPTY", ">=", "<=", ">", "<"
	value      string
}

type parsedQuery struct {
	predicates []queryPredicate
	orderBy    string
	orderDesc  bool
}

var orderedKeywordOps = []string{
	"NOT IN",
	"STARTSWITH",
	"ENDSWITH",
	"ISNOTEMPTY",
	"ISEMPTY",
	"LIKE",
	"IN",
}

var orderedSymbolOps = []string{
	"!=",
	">=",
	"<=",
	"=",
	">",
	"<",
}

// parseSysparmQuery parses a ServiceNow encoded query string delimited by "^".
// Supports predicates with =, !=, LIKE, STARTSWITH, ENDSWITH, IN, NOT IN, ISEMPTY, ISNOTEMPTY,
// >=, <=, >, <, ^OR clauses, ^EQ terminator, and ^ORDERBY / ^ORDERBYDESC directives.
func parseSysparmQuery(raw string) parsedQuery {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return parsedQuery{}
	}
	tokens := strings.Split(raw, "^")
	var pq parsedQuery
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" || tok == "EQ" {
			continue
		}
		if strings.HasPrefix(tok, "ORDERBYDESC") {
			f := strings.TrimSpace(strings.TrimPrefix(tok, "ORDERBYDESC"))
			if f != "" {
				pq.orderBy = f
				pq.orderDesc = true
			}
			continue
		}
		if strings.HasPrefix(tok, "ORDERBY") {
			f := strings.TrimSpace(strings.TrimPrefix(tok, "ORDERBY"))
			if f != "" {
				pq.orderBy = f
				pq.orderDesc = false
			}
			continue
		}

		orPrev := false
		body := tok
		if strings.HasPrefix(body, "OR") && len(body) > 2 {
			// ServiceNow ^OR syntax places uppercase OR immediately before a lowercase field name.
			if next := body[2]; (next >= 'a' && next <= 'z') || next == '_' {
				if p, ok := parseSinglePredicate(body[2:]); ok {
					p.orWithPrev = true
					pq.predicates = append(pq.predicates, p)
					continue
				}
			}
		}
		if p, ok := parseSinglePredicate(body); ok {
			p.orWithPrev = orPrev
			pq.predicates = append(pq.predicates, p)
		}
	}
	return pq
}

func isFieldChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
}

func parseSinglePredicate(s string) (queryPredicate, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return queryPredicate{}, false
	}
	// Read lowercase ServiceNow column name prefix.
	i := 0
	for i < len(s) && isFieldChar(s[i]) {
		i++
	}
	if i == 0 {
		return queryPredicate{}, false
	}
	field := s[:i]
	rest := s[i:]
	hadLeadingSpace := false
	if len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		hadLeadingSpace = true
		rest = strings.TrimLeft(rest, " \t")
	}

	// Match symbol operators first.
	for _, op := range orderedSymbolOps {
		if strings.HasPrefix(rest, op) {
			val := rest[len(op):]
			if hadLeadingSpace {
				val = strings.TrimSpace(val)
			}
			return queryPredicate{field: field, op: op, value: val}, true
		}
	}

	// Match uppercase ServiceNow keyword operators.
	for _, op := range orderedKeywordOps {
		if strings.HasPrefix(rest, op) {
			val := rest[len(op):]
			if hadLeadingSpace || strings.HasPrefix(val, " ") {
				val = strings.TrimSpace(val)
			}
			return queryPredicate{field: field, op: op, value: val}, true
		}
	}
	return queryPredicate{}, false
}

func fieldStringValue(rec map[string]any, field string) string {
	v, ok := rec[field]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		if val, ok := x["value"]; ok {
			return fmt.Sprint(val)
		}
		if disp, ok := x["display_value"]; ok {
			return fmt.Sprint(disp)
		}
		return fmt.Sprint(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func matchPredicate(rec map[string]any, p queryPredicate) bool {
	val := fieldStringValue(rec, p.field)
	switch p.op {
	case "=":
		return strings.EqualFold(val, p.value)
	case "!=":
		return !strings.EqualFold(val, p.value)
	case "LIKE":
		return strings.Contains(strings.ToLower(val), strings.ToLower(p.value))
	case "STARTSWITH":
		return strings.HasPrefix(strings.ToLower(val), strings.ToLower(p.value))
	case "ENDSWITH":
		return strings.HasSuffix(strings.ToLower(val), strings.ToLower(p.value))
	case "IN":
		for _, item := range strings.Split(p.value, ",") {
			if strings.EqualFold(val, strings.TrimSpace(item)) {
				return true
			}
		}
		return false
	case "NOT IN":
		for _, item := range strings.Split(p.value, ",") {
			if strings.EqualFold(val, strings.TrimSpace(item)) {
				return false
			}
		}
		return true
	case "ISEMPTY":
		return strings.TrimSpace(val) == ""
	case "ISNOTEMPTY":
		return strings.TrimSpace(val) != ""
	case ">", ">=", "<", "<=":
		return compareValues(val, p.value, p.op)
	default:
		return true
	}
}

func compareValues(a, b, op string) bool {
	fa, errA := strconv.ParseFloat(strings.TrimSpace(a), 64)
	fb, errB := strconv.ParseFloat(strings.TrimSpace(b), 64)
	var cmp int
	if errA == nil && errB == nil {
		switch {
		case fa < fb:
			cmp = -1
		case fa > fb:
			cmp = 1
		default:
			cmp = 0
		}
	} else {
		cmp = strings.Compare(strings.ToLower(a), strings.ToLower(b))
	}
	switch op {
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	default:
		return false
	}
}

func (pq parsedQuery) matches(rec map[string]any) bool {
	if len(pq.predicates) == 0 {
		return true
	}
	// Evaluate predicates left-to-right; ^OR groups with the preceding predicate into an OR group,
	// while standard ^ predicates act as AND barriers between OR groups.
	groupMatch := matchPredicate(rec, pq.predicates[0])
	for i := 1; i < len(pq.predicates); i++ {
		p := pq.predicates[i]
		if p.orWithPrev {
			groupMatch = groupMatch || matchPredicate(rec, p)
		} else {
			if !groupMatch {
				return false
			}
			groupMatch = matchPredicate(rec, p)
		}
	}
	return groupMatch
}

func (pq parsedQuery) applySort(records []map[string]any) {
	if pq.orderBy == "" || len(records) <= 1 {
		return
	}
	field := pq.orderBy
	desc := pq.orderDesc
	sort.SliceStable(records, func(i, j int) bool {
		a := fieldStringValue(records[i], field)
		b := fieldStringValue(records[j], field)
		if desc {
			return compareValues(a, b, ">")
		}
		return compareValues(a, b, "<")
	})
}

func parseSysparmFields(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func projectRecord(rec map[string]any, fields []string) map[string]any {
	if len(fields) == 0 {
		cp := make(map[string]any, len(rec))
		for k, v := range rec {
			cp[k] = v
		}
		return cp
	}
	out := make(map[string]any, len(fields))
	for _, f := range fields {
		if v, ok := rec[f]; ok {
			out[f] = v
		}
	}
	return out
}
