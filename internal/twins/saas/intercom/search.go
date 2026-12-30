package intercom

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// fieldResolver maps an Intercom search field name to the record's value(s).
// Returning a []string slice indicates a multi-valued field (such as tag_ids or contact_ids).
type fieldResolver func(field string) (any, bool)

// validateSearchQuery ensures a query tree uses supported Intercom Search API operators.
func validateSearchQuery(q *SearchQuery) error {
	if q == nil {
		return fmt.Errorf("query is required")
	}
	op := strings.ToUpper(strings.TrimSpace(q.Operator))
	switch op {
	case "AND", "OR":
		children, err := decodeChildQueries(q.Value)
		if err != nil || len(children) == 0 {
			return fmt.Errorf("operator %s requires a non-empty array of sub-queries", op)
		}
		for i := range children {
			if err := validateSearchQuery(&children[i]); err != nil {
				return err
			}
		}
		return nil
	case "=", "!=", "~", "!~", ">", "<", "IN", "NIN":
		if strings.TrimSpace(q.Field) == "" {
			return fmt.Errorf("field is required for operator %s", q.Operator)
		}
		return nil
	default:
		return fmt.Errorf("unsupported search operator: %q", q.Operator)
	}
}

func decodeChildQueries(raw any) ([]SearchQuery, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var children []SearchQuery
	if err := json.Unmarshal(b, &children); err != nil {
		return nil, err
	}
	return children, nil
}

// evalSearchQuery evaluates a validated SearchQuery tree against a record via resolve.
func evalSearchQuery(q *SearchQuery, resolve fieldResolver) bool {
	if q == nil {
		return true
	}
	op := strings.ToUpper(strings.TrimSpace(q.Operator))
	switch op {
	case "AND":
		children, err := decodeChildQueries(q.Value)
		if err != nil {
			return false
		}
		for i := range children {
			if !evalSearchQuery(&children[i], resolve) {
				return false
			}
		}
		return true
	case "OR":
		children, err := decodeChildQueries(q.Value)
		if err != nil {
			return false
		}
		for i := range children {
			if evalSearchQuery(&children[i], resolve) {
				return true
			}
		}
		return false
	default:
		actual, ok := resolve(strings.TrimSpace(q.Field))
		return matchLeaf(op, actual, ok, q.Value)
	}
}

func matchLeaf(op string, actual any, exists bool, expected any) bool {
	// Handle multi-valued slice fields (e.g. tag_ids, contact_ids, company_ids).
	if list, isList := actual.([]string); isList {
		switch op {
		case "=":
			want := stringifyValue(expected)
			for _, item := range list {
				if strings.EqualFold(item, want) {
					return true
				}
			}
			return false
		case "!=":
			want := stringifyValue(expected)
			for _, item := range list {
				if strings.EqualFold(item, want) {
					return false
				}
			}
			return true
		case "~":
			want := strings.ToLower(stringifyValue(expected))
			for _, item := range list {
				if strings.Contains(strings.ToLower(item), want) {
					return true
				}
			}
			return false
		case "!~":
			want := strings.ToLower(stringifyValue(expected))
			for _, item := range list {
				if strings.Contains(strings.ToLower(item), want) {
					return false
				}
			}
			return true
		case "IN":
			wants := toStringSlice(expected)
			for _, item := range list {
				for _, w := range wants {
					if strings.EqualFold(item, w) {
						return true
					}
				}
			}
			return false
		case "NIN":
			wants := toStringSlice(expected)
			for _, item := range list {
				for _, w := range wants {
					if strings.EqualFold(item, w) {
						return false
					}
				}
			}
			return true
		}
	}

	if !exists || actual == nil {
		if expected == nil {
			return op == "="
		}
		return op == "!=" || op == "!~" || op == "NIN"
	}

	switch op {
	case "=":
		return valuesEqual(actual, expected)
	case "!=":
		return !valuesEqual(actual, expected)
	case "~":
		a := strings.ToLower(stringifyValue(actual))
		b := strings.ToLower(stringifyValue(expected))
		return strings.Contains(a, b)
	case "!~":
		a := strings.ToLower(stringifyValue(actual))
		b := strings.ToLower(stringifyValue(expected))
		return !strings.Contains(a, b)
	case ">":
		af, aok := toFloat64(actual)
		bf, bok := toFloat64(expected)
		if aok && bok {
			return af > bf
		}
		return stringifyValue(actual) > stringifyValue(expected)
	case "<":
		af, aok := toFloat64(actual)
		bf, bok := toFloat64(expected)
		if aok && bok {
			return af < bf
		}
		return stringifyValue(actual) < stringifyValue(expected)
	case "IN":
		wants := toStringSlice(expected)
		act := stringifyValue(actual)
		for _, w := range wants {
			if strings.EqualFold(act, w) {
				return true
			}
		}
		return false
	case "NIN":
		wants := toStringSlice(expected)
		act := stringifyValue(actual)
		for _, w := range wants {
			if strings.EqualFold(act, w) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func valuesEqual(actual, expected any) bool {
	if expected == nil {
		return actual == nil || stringifyValue(actual) == ""
	}
	if ab, aok := actual.(bool); aok {
		if eb, eok := expected.(bool); eok {
			return ab == eb
		}
		return strings.EqualFold(strconv.FormatBool(ab), stringifyValue(expected))
	}
	if af, aok := toFloat64(actual); aok {
		if ef, eok := toFloat64(expected); eok {
			return af == ef
		}
	}
	return strings.EqualFold(stringifyValue(actual), stringifyValue(expected))
}

func toFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case float64:
		return x, true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func stringifyValue(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

func toStringSlice(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			out = append(out, stringifyValue(item))
		}
		return out
	default:
		return []string{stringifyValue(v)}
	}
}
