package stripe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// parseStripeBody parses either a JSON body or a Stripe application/x-www-form-urlencoded body
// (including nested bracket notation like metadata[order_id]=123, items[0][price]=price_1,
// and enabled_events[]=charge.succeeded) into a structured map alongside the raw body bytes.
func parseStripeBody(r *http.Request) (map[string]any, []byte, error) {
	if r.Body == nil {
		return map[string]any{}, nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return map[string]any{}, raw, nil
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, raw, err
		}
		if m == nil {
			m = map[string]any{}
		}
		return m, raw, nil
	}
	params, err := parseBracketedForm(trimmed)
	if err != nil {
		return nil, raw, err
	}
	return params, raw, nil
}

// parseBracketedForm parses URL-encoded key=value pairs with Stripe-style bracket notation.
func parseBracketedForm(encoded string) (map[string]any, error) {
	root := map[string]any{}
	if strings.TrimSpace(encoded) == "" {
		return root, nil
	}
	pairs := strings.Split(encoded, "&")
	for _, pair := range pairs {
		if pair == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(pair, "=")
		k, err := url.QueryUnescape(kRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid form key %q: %w", kRaw, err)
		}
		v := ""
		if hasEq {
			v, err = url.QueryUnescape(vRaw)
			if err != nil {
				return nil, fmt.Errorf("invalid form value for %q: %w", k, err)
			}
		}
		tokens := splitBracketKey(k)
		if len(tokens) == 0 {
			continue
		}
		insertBracketed(root, tokens, v)
	}
	return root, nil
}

// splitBracketKey converts "items[0][price]" into ["items", "0", "price"]
// and "enabled_events[]" into ["enabled_events", ""].
func splitBracketKey(key string) []string {
	idx := strings.IndexByte(key, '[')
	if idx < 0 {
		return []string{key}
	}
	tokens := []string{key[:idx]}
	rest := key[idx:]
	for len(rest) > 0 {
		if rest[0] != '[' {
			break
		}
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			tokens = append(tokens, rest[1:])
			break
		}
		tokens = append(tokens, rest[1:end])
		rest = rest[end+1:]
	}
	return tokens
}

// insertBracketed inserts value at path tokens inside target.
func insertBracketed(target map[string]any, tokens []string, value string) {
	if len(tokens) == 1 {
		key := tokens[0]
		if existing, ok := target[key]; ok {
			switch cur := existing.(type) {
			case []any:
				target[key] = append(cur, value)
			default:
				target[key] = []any{cur, value}
			}
		} else {
			target[key] = value
		}
		return
	}

	head := tokens[0]
	next := tokens[1]

	// Handle push syntax like enabled_events[]=foo or items[][price]=bar.
	if next == "" {
		var list []any
		if existing, ok := target[head].([]any); ok {
			list = existing
		}
		if len(tokens) == 2 {
			target[head] = append(list, value)
			return
		}
		// Nested fields under []: attach to a new map element if the last element already has the target key.
		var elem map[string]any
		if len(list) > 0 {
			if last, ok := list[len(list)-1].(map[string]any); ok {
				if _, exists := last[tokens[2]]; !exists {
					elem = last
				}
			}
		}
		if elem == nil {
			elem = map[string]any{}
			list = append(list, elem)
		}
		insertBracketed(elem, tokens[2:], value)
		target[head] = list
		return
	}

	child, ok := target[head].(map[string]any)
	if !ok {
		child = map[string]any{}
		target[head] = child
	}
	insertBracketed(child, tokens[1:], value)
}

func requestDigest(method, path, account string, rawBody []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(path))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(account))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(rawBody)
	return hex.EncodeToString(h.Sum(nil))
}

func hasParam(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	_, ok := m[key]
	return ok
}

func strParam(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func int64Param(m map[string]any, key string) (int64, bool, error) {
	if m == nil {
		return 0, false, nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	switch x := v.(type) {
	case float64:
		return int64(x), true, nil
	case int:
		return int64(x), true, nil
	case int64:
		return x, true, nil
	case json.Number:
		n, err := x.Int64()
		return n, true, err
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false, nil
		}
		n, err := strconv.ParseInt(s, 10, 64)
		return n, true, err
	default:
		return 0, true, fmt.Errorf("invalid integer for %s", key)
	}
}

func boolParam(m map[string]any, key string, def bool) (bool, bool) {
	if m == nil {
		return def, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def, false
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		if s == "true" || s == "1" {
			return true, true
		}
		if s == "false" || s == "0" {
			return false, true
		}
		return def, false
	case float64:
		return x != 0, true
	default:
		return def, false
	}
}

func mapParam(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	sub, _ := m[key].(map[string]any)
	return sub
}

// sliceParam extracts a slice from either a JSON array ([]any / []string)
// or a Stripe numeric-indexed form map (e.g., {"0": ..., "1": ...}).
func sliceParam(m map[string]any, key string) []any {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	return toAnySlice(v)
}

func toAnySlice(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	case map[string]any:
		type indexed struct {
			idx int
			val any
		}
		items := make([]indexed, 0, len(x))
		for k, val := range x {
			idx, err := strconv.Atoi(k)
			if err != nil {
				return nil
			}
			items = append(items, indexed{idx: idx, val: val})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].idx < items[j].idx })
		out := make([]any, len(items))
		for i, it := range items {
			out[i] = it.val
		}
		return out
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []any{x}
	default:
		return nil
	}
}

func stringSliceParam(m map[string]any, key string) []string {
	raw := sliceParam(m, key)
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, elem := range raw {
		if s := strings.TrimSpace(fmt.Sprint(elem)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// mergeMetadata merges Stripe metadata updates onto an existing map.
// Per Stripe docs, setting metadata="" clears all keys; setting metadata[k]="" deletes key k.
func mergeMetadata(existing map[string]string, params map[string]any) map[string]string {
	out := make(map[string]string, len(existing))
	for k, v := range existing {
		out[k] = v
	}
	raw, exists := params["metadata"]
	if !exists {
		return out
	}
	if raw == nil {
		return map[string]string{}
	}
	if s, ok := raw.(string); ok && strings.TrimSpace(s) == "" {
		return map[string]string{}
	}
	if mp, ok := raw.(map[string]any); ok {
		for k, v := range mp {
			if v == nil {
				delete(out, k)
				continue
			}
			sv := fmt.Sprint(v)
			if sv == "" {
				delete(out, k)
			} else {
				out[k] = sv
			}
		}
	}
	return out
}

func parseAddressParam(m map[string]any, key string) *Address {
	sub := mapParam(m, key)
	if len(sub) == 0 {
		return nil
	}
	return &Address{
		City:       strParam(sub, "city"),
		Country:    strParam(sub, "country"),
		Line1:      strParam(sub, "line1"),
		Line2:      strParam(sub, "line2"),
		PostalCode: strParam(sub, "postal_code"),
		State:      strParam(sub, "state"),
	}
}

func parseShippingParam(m map[string]any, key string) *ShippingDetails {
	sub := mapParam(m, key)
	if len(sub) == 0 {
		return nil
	}
	return &ShippingDetails{
		Address: parseAddressParam(sub, "address"),
		Name:    strParam(sub, "name"),
		Phone:   strParam(sub, "phone"),
	}
}

// createdFilter handles Stripe query filters: created=<unix>, created[gt], created[gte], created[lt], created[lte].
type createdFilter struct {
	eq  *int64
	gt  *int64
	gte *int64
	lt  *int64
	lte *int64
}

func parseCreatedFilter(q url.Values) createdFilter {
	var cf createdFilter
	parsePtr := func(key string) *int64 {
		raw := strings.TrimSpace(q.Get(key))
		if raw == "" {
			return nil
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil
		}
		return &v
	}
	cf.eq = parsePtr("created")
	cf.gt = parsePtr("created[gt]")
	cf.gte = parsePtr("created[gte]")
	cf.lt = parsePtr("created[lt]")
	cf.lte = parsePtr("created[lte]")
	return cf
}

func (cf createdFilter) matches(ts int64) bool {
	if cf.eq != nil && ts != *cf.eq {
		return false
	}
	if cf.gt != nil && !(ts > *cf.gt) {
		return false
	}
	if cf.gte != nil && !(ts >= *cf.gte) {
		return false
	}
	if cf.lt != nil && !(ts < *cf.lt) {
		return false
	}
	if cf.lte != nil && !(ts <= *cf.lte) {
		return false
	}
	return true
}

func queryStringSlice(q url.Values, base string) []string {
	var out []string
	for k, vals := range q {
		if k == base || k == base+"[]" || (strings.HasPrefix(k, base+"[") && strings.HasSuffix(k, "]")) {
			for _, v := range vals {
				if s := strings.TrimSpace(v); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}
