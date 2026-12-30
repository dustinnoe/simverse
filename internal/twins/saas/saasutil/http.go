package saasutil

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// WriteJSON writes a JSON response with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// DecodeJSON decodes a JSON request body into dst.
func DecodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	return json.NewDecoder(r.Body).Decode(dst)
}

// ParseFormOrJSON reads either a JSON body or application/x-www-form-urlencoded body into a map.
func ParseFormOrJSON(r *http.Request) (map[string]any, error) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, err
		}
		if m == nil {
			m = map[string]any{}
		}
		return m, nil
	}
	vals, err := url.ParseQuery(trimmed)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(vals))
	for k, v := range vals {
		if len(v) == 1 {
			out[k] = v[0]
		} else if len(v) > 1 {
			out[k] = v
		}
	}
	return out, nil
}

// StringParam returns a trimmed string from a generic map or empty string.
func StringParam(m map[string]any, key string) string {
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

// IntQuery parses an integer query parameter with a default and upper clamp.
func IntQuery(r *http.Request, key string, def, max int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return def
	}
	if max > 0 && v > max {
		return max
	}
	return v
}

// PaginateSlice slices items by offset and limit, returning the page and whether more items follow.
func PaginateSlice[T any](items []T, offset, limit int) ([]T, bool) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	if offset >= len(items) {
		return []T{}, false
	}
	end := offset + limit
	hasMore := end < len(items)
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end], hasMore
}

// RandomID generates a URL-safe random hex identifier with an optional prefix.
func RandomID(prefix string, nBytes int) string {
	if nBytes <= 0 {
		nBytes = 8
	}
	buf := make([]byte, nBytes)
	_, _ = rand.Read(buf)
	return prefix + hex.EncodeToString(buf)
}

// ParseAuthHeader splits an Authorization header into its scheme and credential value.
func ParseAuthHeader(r *http.Request) (scheme, value string) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return "", ""
	}
	parts := strings.SplitN(raw, " ", 2)
	if len(parts) == 1 {
		return "", strings.TrimSpace(parts[0])
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
}

// ExtractBearer extracts the token from an "Authorization: Bearer <token>" header.
func ExtractBearer(r *http.Request) (string, bool) {
	scheme, val := ParseAuthHeader(r)
	if !strings.EqualFold(scheme, "Bearer") || val == "" {
		return "", false
	}
	return val, true
}

// ExtractSchemeToken extracts a token from "Authorization: <Scheme> <token>".
func ExtractSchemeToken(r *http.Request, wantScheme string) (string, bool) {
	scheme, val := ParseAuthHeader(r)
	if !strings.EqualFold(scheme, wantScheme) || val == "" {
		return "", false
	}
	return val, true
}

// ExtractRawAuth returns the raw Authorization value when no scheme prefix is used.
func ExtractRawAuth(r *http.Request) (string, bool) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" || strings.Contains(raw, " ") {
		return "", false
	}
	return raw, true
}

// ExtractBasic extracts username and password from HTTP Basic Auth.
func ExtractBasic(r *http.Request) (user, pass string, ok bool) {
	return r.BasicAuth()
}

// ExtractPagerDutyToken extracts the token from "Authorization: Token token=<value>".
func ExtractPagerDutyToken(r *http.Request) (string, bool) {
	scheme, val := ParseAuthHeader(r)
	if !strings.EqualFold(scheme, "Token") || val == "" {
		return "", false
	}
	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "token=") {
		tok := strings.TrimSpace(val[len("token="):])
		tok = strings.Trim(tok, `"`)
		return tok, tok != ""
	}
	return "", false
}

// HMACSHA256Hex returns the lowercase hex HMAC-SHA256 digest of payload using secret.
func HMACSHA256Hex(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// HMACSHA256Base64 returns the standard base64 HMAC-SHA256 digest of payload using secret.
func HMACSHA256Base64(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(payload)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// HMACSHA1Hex returns the lowercase hex HMAC-SHA1 digest of payload using secret.
func HMACSHA1Hex(secret string, payload []byte) string {
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}
