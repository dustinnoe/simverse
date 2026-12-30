package xero

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// round2 rounds a monetary value to 2 decimal places.
func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// computeLineItems recalculates LineAmount, SubTotal, TotalTax, and Total for an Invoice or BankTransaction.
func computeLineItems(items []LineItem, lineAmountTypes string) ([]LineItem, float64, float64, float64) {
	if lineAmountTypes == "" {
		lineAmountTypes = "Exclusive"
	}
	out := make([]LineItem, len(items))
	var subTotal, totalTax, total float64
	for i, li := range items {
		if li.Quantity == 0 && li.UnitAmount != 0 {
			li.Quantity = 1
		}
		if li.LineAmount == 0 && (li.Quantity != 0 || li.UnitAmount != 0) {
			gross := li.Quantity * li.UnitAmount
			if li.DiscountRate > 0 {
				gross = gross * (1 - li.DiscountRate/100.0)
			}
			li.LineAmount = round2(gross)
		} else {
			li.LineAmount = round2(li.LineAmount)
		}
		li.TaxAmount = round2(li.TaxAmount)
		out[i] = li

		switch strings.ToLower(lineAmountTypes) {
		case "inclusive":
			total += li.LineAmount
			totalTax += li.TaxAmount
			subTotal += li.LineAmount - li.TaxAmount
		case "notax":
			subTotal += li.LineAmount
			total += li.LineAmount
		default: // Exclusive
			subTotal += li.LineAmount
			totalTax += li.TaxAmount
			total += li.LineAmount + li.TaxAmount
		}
	}
	return out, round2(subTotal), round2(totalTax), round2(total)
}

// matchesWhere evaluates a Xero Accounting API `where` query expression against a record.
// Supported forms:
//   - Logical combinators: AND, &&, OR, || (OR binds looser than AND)
//   - Comparisons: ==, !=, >=, <=, >, <
//   - String methods: Field.Contains("val"), Field.StartsWith("val"), Field.EndsWith("val")
//   - Value literals: "string", Guid("uuid"), booleans, numbers
//   - Nested dotted field paths: Contact.ContactID, Contact.Name, Invoice.InvoiceID
func matchesWhere(record any, expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true
	}
	b, err := json.Marshal(record)
	if err != nil {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	return evalWhereOr(m, expr)
}

func evalWhereOr(m map[string]any, expr string) bool {
	orParts := splitTopLevel(expr, []string{"||", " OR ", " or "})
	for _, part := range orParts {
		if evalWhereAnd(m, strings.TrimSpace(part)) {
			return true
		}
	}
	return false
}

func evalWhereAnd(m map[string]any, expr string) bool {
	andParts := splitTopLevel(expr, []string{"&&", " AND ", " and "})
	for _, part := range andParts {
		if !evalWhereClause(m, strings.TrimSpace(part)) {
			return false
		}
	}
	return true
}

func evalWhereClause(m map[string]any, clause string) bool {
	clause = strings.TrimSpace(clause)
	// Strip balanced outer parentheses.
	for strings.HasPrefix(clause, "(") && strings.HasSuffix(clause, ")") && isBalancedParens(clause[1:len(clause)-1]) {
		clause = strings.TrimSpace(clause[1 : len(clause)-1])
	}
	if clause == "" {
		return true
	}

	// Handle method syntax: Field.Contains("..."), Field.StartsWith("..."), Field.EndsWith("...")
	for _, method := range []string{".Contains(", ".StartsWith(", ".EndsWith("} {
		idx := indexOutsideQuotesFold(clause, method)
		if idx > 0 && strings.HasSuffix(clause, ")") {
			fieldPath := strings.TrimSpace(clause[:idx])
			argRaw := strings.TrimSpace(clause[idx+len(method) : len(clause)-1])
			needle := unquoteWhereLiteral(argRaw)
			val, ok := lookupFieldPath(m, fieldPath)
			if !ok {
				return false
			}
			haystack := strings.ToLower(fmt.Sprint(val))
			needleLower := strings.ToLower(needle)
			switch method {
			case ".Contains(":
				return strings.Contains(haystack, needleLower)
			case ".StartsWith(":
				return strings.HasPrefix(haystack, needleLower)
			case ".EndsWith(":
				return strings.HasSuffix(haystack, needleLower)
			}
		}
	}

	// Handle comparison operators (order matters: two-char ops before one-char ops).
	for _, op := range []string{"==", "!=", ">=", "<=", ">", "<"} {
		idx := indexOutsideQuotes(clause, op)
		if idx > 0 {
			lhs := strings.TrimSpace(clause[:idx])
			rhs := strings.TrimSpace(clause[idx+len(op):])
			val, ok := lookupFieldPath(m, lhs)
			if !ok {
				if op == "!=" {
					return !strings.EqualFold(rhs, "null")
				}
				return strings.EqualFold(rhs, "null") && op == "=="
			}
			return compareValues(val, op, rhs)
		}
	}

	// Fallback: bare boolean field.
	if val, ok := lookupFieldPath(m, clause); ok {
		if bv, isBool := val.(bool); isBool {
			return bv
		}
	}
	return false
}

func compareValues(lhs any, op, rhsRaw string) bool {
	rhsStr := unquoteWhereLiteral(rhsRaw)

	// Null check
	if strings.EqualFold(strings.TrimSpace(rhsRaw), "null") {
		isNil := lhs == nil || fmt.Sprint(lhs) == ""
		if op == "==" {
			return isNil
		}
		if op == "!=" {
			return !isNil
		}
		return false
	}

	// Boolean comparison
	if lb, ok := lhs.(bool); ok {
		rb, err := strconv.ParseBool(strings.ToLower(rhsStr))
		if err != nil {
			return false
		}
		switch op {
		case "==":
			return lb == rb
		case "!=":
			return lb != rb
		}
		return false
	}

	// Numeric comparison
	if lf, ok := toFloat(lhs); ok {
		if rf, err := strconv.ParseFloat(rhsStr, 64); err == nil {
			switch op {
			case "==":
				return math.Abs(lf-rf) < 1e-9
			case "!=":
				return math.Abs(lf-rf) >= 1e-9
			case ">":
				return lf > rf
			case ">=":
				return lf >= rf
			case "<":
				return lf < rf
			case "<=":
				return lf <= rf
			}
		}
	}

	// String comparison (case-insensitive for == / !=, lexical for < / >)
	ls := fmt.Sprint(lhs)
	switch op {
	case "==":
		return strings.EqualFold(ls, rhsStr)
	case "!=":
		return !strings.EqualFold(ls, rhsStr)
	case ">":
		return ls > rhsStr
	case ">=":
		return ls >= rhsStr
	case "<":
		return ls < rhsStr
	case "<=":
		return ls <= rhsStr
	}
	return false
}

func unquoteWhereLiteral(raw string) string {
	s := strings.TrimSpace(raw)
	// Support Xero Guid("...") wrapper.
	if len(s) >= 6 && strings.EqualFold(s[:5], "guid(") && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[5 : len(s)-1])
	}
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = s[1 : len(s)-1]
	}
	return s
}

func lookupFieldPath(m map[string]any, path string) (any, bool) {
	parts := strings.Split(path, ".")
	var cur any = m
	for _, p := range parts {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		found := false
		for k, v := range obj {
			if strings.EqualFold(k, p) {
				cur = v
				found = true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return cur, true
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	default:
		return 0, false
	}
}

func splitTopLevel(s string, seps []string) []string {
	var out []string
	var inQuote byte
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '(' {
			depth++
			continue
		}
		if c == ')' && depth > 0 {
			depth--
			continue
		}
		if depth == 0 {
			for _, sep := range seps {
				if i+len(sep) <= len(s) && s[i:i+len(sep)] == sep {
					out = append(out, s[start:i])
					i += len(sep) - 1
					start = i + 1
					break
				}
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func indexOutsideQuotes(s, needle string) int {
	var inQuote byte
	depth := 0
	for i := 0; i <= len(s)-len(needle); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '(' {
			depth++
			continue
		}
		if c == ')' && depth > 0 {
			depth--
			continue
		}
		if depth == 0 && s[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func indexOutsideQuotesFold(s, needle string) int {
	lower := strings.ToLower(s)
	return indexOutsideQuotes(lower, strings.ToLower(needle))
}

func isBalancedParens(s string) bool {
	depth := 0
	var inQuote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// sortRecordsByOrder sorts a slice of records according to Xero's `order` query parameter
// (for example, "Name ASC", "Date DESC", "Total DESC").
func sortRecordsByOrder[T any](items []T, orderExpr string) {
	orderExpr = strings.TrimSpace(orderExpr)
	if orderExpr == "" || len(items) < 2 {
		return
	}
	fields := strings.Fields(orderExpr)
	if len(fields) == 0 {
		return
	}
	fieldPath := fields[0]
	desc := len(fields) > 1 && strings.EqualFold(fields[1], "DESC")

	type entry struct {
		item T
		val  any
	}
	wrapped := make([]entry, len(items))
	for i, it := range items {
		var m map[string]any
		if b, err := json.Marshal(it); err == nil {
			_ = json.Unmarshal(b, &m)
		}
		v, _ := lookupFieldPath(m, fieldPath)
		wrapped[i] = entry{item: it, val: v}
	}

	sort.SliceStable(wrapped, func(i, j int) bool {
		a, b := wrapped[i].val, wrapped[j].val
		var less bool
		if fa, okA := toFloat(a); okA {
			if fb, okB := toFloat(b); okB {
				less = fa < fb
				if desc {
					return fa > fb
				}
				return less
			}
		}
		sa, sb := strings.ToLower(fmt.Sprint(a)), strings.ToLower(fmt.Sprint(b))
		if desc {
			return sa > sb
		}
		return sa < sb
	})

	for i, w := range wrapped {
		items[i] = w.item
	}
}

// paginateXero applies Xero's 1-indexed `page` parameter (100 records per page when page > 0).
func paginateXero[T any](items []T, page int) []T {
	if page <= 0 {
		if items == nil {
			return []T{}
		}
		return items
	}
	const pageSize = 100
	offset := (page - 1) * pageSize
	if offset >= len(items) {
		return []T{}
	}
	end := offset + pageSize
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

// parseCSVSet splits a comma-separated query parameter into a case-insensitive lookup set.
func parseCSVSet(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out[strings.ToLower(part)] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
