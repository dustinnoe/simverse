package storage

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	s3XMLNS      = "http://s3.amazonaws.com/doc/2006-03-01/"
	maxS3ObjSize = 16 * 1024 * 1024 // 16 MiB safety cap for in-memory/SQLite twin objects
)

type s3ListAllMyBucketsResult struct {
	XMLName xml.Name        `xml:"ListAllMyBucketsResult"`
	Xmlns   string          `xml:"xmlns,attr"`
	Owner   s3Owner         `xml:"Owner"`
	Buckets []s3BucketEntry `xml:"Buckets>Bucket"`
}

type s3Owner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}

type s3BucketEntry struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

type s3ListBucketResult struct {
	XMLName        xml.Name           `xml:"ListBucketResult"`
	Xmlns          string             `xml:"xmlns,attr"`
	Name           string             `xml:"Name"`
	Prefix         string             `xml:"Prefix"`
	Delimiter      string             `xml:"Delimiter,omitempty"`
	KeyCount       int                `xml:"KeyCount"`
	MaxKeys        int                `xml:"MaxKeys"`
	IsTruncated    bool               `xml:"IsTruncated"`
	Contents       []s3ObjectSummary  `xml:"Contents"`
	CommonPrefixes []s3CommonPrefix   `xml:"CommonPrefixes,omitempty"`
}

type s3ObjectSummary struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

type s3CommonPrefix struct {
	Prefix string `xml:"Prefix"`
}

type s3ErrorResponse struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource,omitempty"`
	RequestID string   `xml:"RequestId"`
}

func (t *Twin) handleS3HTTP(w http.ResponseWriter, r *http.Request) {
	reqID := fmt.Sprintf("SIMV%012X", time.Now().UTC().UnixNano()&0xFFFFFFFFFFFF)
	w.Header().Set("Server", "MinIO")
	w.Header().Set("x-amz-request-id", reqID)

	// Unauthenticated MinIO liveness/readiness probes.
	if r.Method == http.MethodGet && (r.URL.Path == "/minio/health/live" || r.URL.Path == "/minio/health/ready") {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Read body once so SigV4 payload verification and PUT object storage share the exact bytes.
	var body []byte
	if r.Body != nil {
		limited := io.LimitReader(r.Body, maxS3ObjSize+1)
		var err error
		body, err = io.ReadAll(limited)
		if err != nil {
			writeS3Error(w, http.StatusBadRequest, "IncompleteBody", "Failed to read request body", r.URL.Path, reqID)
			return
		}
		if len(body) > maxS3ObjSize {
			writeS3Error(w, http.StatusRequestEntityTooLarge, "EntityTooLarge", "Object exceeds 16 MiB twin limit", r.URL.Path, reqID)
			return
		}
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	requireAuth := st.isAuthRequired()
	s3Creds := st.S3
	user := st.Username
	pass := st.Password
	t.mu.Unlock()

	if requireAuth {
		if code, msg := verifyS3Auth(r, body, s3Creds, user, pass); code != "" {
			t.emitEvent("auth", "warn", "s3", "S3 authentication failed: "+code, map[string]any{
				"code":        code,
				"method":      r.Method,
				"path":        r.URL.Path,
				"remote_addr": r.RemoteAddr,
			})
			writeS3Error(w, http.StatusForbidden, code, msg, r.URL.Path, reqID)
			return
		}
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if trimmed == "" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "Method not allowed on service root", r.URL.Path, reqID)
			return
		}
		t.handleS3ListBuckets(w, r)
		return
	}

	bucket, key, hasSlash := strings.Cut(trimmed, "/")
	if !hasSlash || key == "" {
		t.handleS3Bucket(w, r, bucket, reqID)
		return
	}
	t.handleS3Object(w, r, bucket, key, body, reqID)
}

func (t *Twin) handleS3ListBuckets(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	names := make([]string, 0, len(st.S3.Buckets))
	for name := range st.S3.Buckets {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]s3BucketEntry, 0, len(names))
	for _, name := range names {
		b := st.S3.Buckets[name]
		entries = append(entries, s3BucketEntry{
			Name:         b.Name,
			CreationDate: b.CreationDate,
		})
	}
	owner := st.S3.AccessKey
	t.mu.Unlock()

	resp := s3ListAllMyBucketsResult{
		Xmlns: s3XMLNS,
		Owner: s3Owner{
			ID:          "simverse-" + t.id,
			DisplayName: owner,
		},
		Buckets: entries,
	}
	writeS3XML(w, http.StatusOK, resp)
}

func (t *Twin) handleS3Bucket(w http.ResponseWriter, r *http.Request, bucket, reqID string) {
	switch r.Method {
	case http.MethodPut:
		if strings.TrimSpace(bucket) == "" || strings.ContainsAny(bucket, " /\\") {
			writeS3Error(w, http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", "/"+bucket, reqID)
			return
		}
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		if _, exists := st.S3.Buckets[bucket]; exists {
			t.mu.Unlock()
			writeS3Error(w, http.StatusConflict, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.", "/"+bucket, reqID)
			return
		}
		st.S3.Buckets[bucket] = &S3Bucket{
			Name:         bucket,
			CreationDate: time.Now().UTC().Format(time.RFC3339),
			Objects:      make(map[string]*S3Object),
		}
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "s3", fmt.Sprintf("S3 bucket created: %s", bucket), map[string]any{
			"bucket":      bucket,
			"remote_addr": r.RemoteAddr,
		})
		w.Header().Set("Location", "/"+bucket)
		w.WriteHeader(http.StatusOK)

	case http.MethodHead:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		_, exists := st.S3.Buckets[bucket]
		t.mu.Unlock()
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		b, exists := st.S3.Buckets[bucket]
		if !exists {
			t.mu.Unlock()
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucket, reqID)
			return
		}
		if len(b.Objects) > 0 {
			t.mu.Unlock()
			writeS3Error(w, http.StatusConflict, "BucketNotEmpty", "The bucket you tried to delete is not empty.", "/"+bucket, reqID)
			return
		}
		delete(st.S3.Buckets, bucket)
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "s3", fmt.Sprintf("S3 bucket deleted: %s", bucket), map[string]any{
			"bucket":      bucket,
			"remote_addr": r.RemoteAddr,
		})
		w.WriteHeader(http.StatusNoContent)

	case http.MethodGet:
		prefix := r.URL.Query().Get("prefix")
		delimiter := r.URL.Query().Get("delimiter")
		maxKeys := 1000
		if mkStr := r.URL.Query().Get("max-keys"); mkStr != "" {
			if n, err := strconv.Atoi(mkStr); err == nil && n > 0 && n <= 1000 {
				maxKeys = n
			}
		}

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		b, exists := st.S3.Buckets[bucket]
		if !exists {
			t.mu.Unlock()
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", "/"+bucket, reqID)
			return
		}
		keys := make([]string, 0, len(b.Objects))
		for k := range b.Objects {
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)

		contents := make([]s3ObjectSummary, 0, len(keys))
		commonSet := make(map[string]struct{})
		var commonPrefixes []s3CommonPrefix
		truncated := false

		for _, k := range keys {
			if delimiter != "" {
				rest := strings.TrimPrefix(k, prefix)
				if idx := strings.Index(rest, delimiter); idx >= 0 {
					cp := prefix + rest[:idx+len(delimiter)]
					if _, seen := commonSet[cp]; !seen {
						if len(contents)+len(commonPrefixes) >= maxKeys {
							truncated = true
							break
						}
						commonSet[cp] = struct{}{}
						commonPrefixes = append(commonPrefixes, s3CommonPrefix{Prefix: cp})
					}
					continue
				}
			}
			if len(contents)+len(commonPrefixes) >= maxKeys {
				truncated = true
				break
			}
			obj := b.Objects[k]
			contents = append(contents, s3ObjectSummary{
				Key:          obj.Key,
				LastModified: obj.LastModified,
				ETag:         `"` + obj.ETag + `"`,
				Size:         obj.Size,
				StorageClass: "STANDARD",
			})
		}
		t.mu.Unlock()

		resp := s3ListBucketResult{
			Xmlns:          s3XMLNS,
			Name:           bucket,
			Prefix:         prefix,
			Delimiter:      delimiter,
			KeyCount:       len(contents) + len(commonPrefixes),
			MaxKeys:        maxKeys,
			IsTruncated:    truncated,
			Contents:       contents,
			CommonPrefixes: commonPrefixes,
		}
		writeS3XML(w, http.StatusOK, resp)

	default:
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", "/"+bucket, reqID)
	}
}

func (t *Twin) handleS3Object(w http.ResponseWriter, r *http.Request, bucket, key string, body []byte, reqID string) {
	resource := "/" + bucket + "/" + key

	switch r.Method {
	case http.MethodPut:
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = detectContentType(key, body)
		}
		meta := make(map[string]string)
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
				meta[strings.TrimPrefix(lk, "x-amz-meta-")] = vals[0]
			}
		}
		etag := md5Hex(body)
		nowStr := time.Now().UTC().Format(time.RFC3339)
		dataCopy := append([]byte(nil), body...)

		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		b, exists := st.S3.Buckets[bucket]
		if !exists {
			t.mu.Unlock()
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", resource, reqID)
			return
		}
		b.Objects[key] = &S3Object{
			Key:          key,
			Data:         dataCopy,
			ContentType:  ct,
			ETag:         etag,
			Size:         int64(len(dataCopy)),
			LastModified: nowStr,
			Metadata:     meta,
		}
		_ = t.saveStateLocked(r.Context(), st)
		t.mu.Unlock()

		t.emitEvent("audit", "info", "s3", fmt.Sprintf("S3 object uploaded: %s/%s (%d bytes)", bucket, key, len(dataCopy)), map[string]any{
			"bucket":      bucket,
			"key":         key,
			"size":        len(dataCopy),
			"etag":        etag,
			"remote_addr": r.RemoteAddr,
		})
		w.Header().Set("ETag", `"`+etag+`"`)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet, http.MethodHead:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		b, exists := st.S3.Buckets[bucket]
		if !exists {
			t.mu.Unlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", resource, reqID)
			return
		}
		obj, ok := b.Objects[key]
		if !ok {
			t.mu.Unlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", resource, reqID)
			return
		}
		objCopy := *obj
		objCopy.Data = append([]byte(nil), obj.Data...)
		if len(obj.Metadata) > 0 {
			objCopy.Metadata = make(map[string]string, len(obj.Metadata))
			for mk, mv := range obj.Metadata {
				objCopy.Metadata[mk] = mv
			}
		}
		t.mu.Unlock()

		ct := objCopy.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Length", strconv.FormatInt(objCopy.Size, 10))
		w.Header().Set("ETag", `"`+objCopy.ETag+`"`)
		if ts, err := time.Parse(time.RFC3339, objCopy.LastModified); err == nil {
			w.Header().Set("Last-Modified", ts.UTC().Format(http.TimeFormat))
		}
		for mk, mv := range objCopy.Metadata {
			w.Header().Set("X-Amz-Meta-"+mk, mv)
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(objCopy.Data)
		}

	case http.MethodDelete:
		t.mu.Lock()
		st := t.loadStateLocked(r.Context())
		b, exists := st.S3.Buckets[bucket]
		if !exists {
			t.mu.Unlock()
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist.", resource, reqID)
			return
		}
		_, existed := b.Objects[key]
		if existed {
			delete(b.Objects, key)
			_ = t.saveStateLocked(r.Context(), st)
		}
		t.mu.Unlock()

		t.emitEvent("audit", "warn", "s3", fmt.Sprintf("S3 object deleted: %s/%s", bucket, key), map[string]any{
			"bucket":      bucket,
			"key":         key,
			"existed":     existed,
			"remote_addr": r.RemoteAddr,
		})
		w.WriteHeader(http.StatusNoContent)

	default:
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", resource, reqID)
	}
}

func writeS3XML(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	_ = enc.Encode(payload)
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeS3Error(w http.ResponseWriter, status int, code, msg, resource, reqID string) {
	writeS3XML(w, status, s3ErrorResponse{
		Code:      code,
		Message:   msg,
		Resource:  resource,
		RequestID: reqID,
	})
}

func detectContentType(key string, data []byte) string {
	switch strings.ToLower(filepath.Ext(key)) {
	case ".json":
		return "application/json"
	case ".xml":
		return "application/xml"
	case ".txt", ".log", ".csv":
		return "text/plain; charset=utf-8"
	case ".sql":
		return "application/sql"
	case ".gz":
		return "application/gzip"
	}
	if len(data) > 0 {
		return http.DetectContentType(data)
	}
	return "application/octet-stream"
}

// verifyS3Auth validates AWS Signature Version 4, Bearer token, or HTTP Basic Auth.
// Returns ("", "") when authorized, or (s3ErrorCode, message) on failure.
func verifyS3Auth(r *http.Request, body []byte, creds S3State, username, password string) (string, string) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return "AccessDenied", "Access Denied: missing Authorization header"
	}

	if strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		expected := creds.BearerToken
		if expected == "" {
			expected = creds.SecretKey
		}
		if expected != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
			return "", ""
		}
		return "AccessDenied", "Invalid bearer token"
	}

	if strings.HasPrefix(auth, "Basic ") {
		u, p, ok := r.BasicAuth()
		if ok && ((u == creds.AccessKey && p == creds.SecretKey) || (u == username && p == password)) {
			return "", ""
		}
		return "AccessDenied", "Invalid basic credentials"
	}

	if strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return verifyAWSSigV4(r, body, strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), creds)
	}

	return "AccessDenied", "Unsupported Authorization scheme"
}

func verifyAWSSigV4(r *http.Request, body []byte, params string, creds S3State) (string, string) {
	parts := make(map[string]string)
	for _, seg := range strings.Split(params, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(seg), "=")
		if ok {
			parts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	credField := parts["Credential"]
	signedHeaders := parts["SignedHeaders"]
	sigHex := parts["Signature"]
	if credField == "" || signedHeaders == "" || sigHex == "" {
		return "AuthorizationHeaderMalformed", "Malformed AWS4-HMAC-SHA256 Authorization header"
	}

	credParts := strings.Split(credField, "/")
	if len(credParts) != 5 || credParts[4] != "aws4_request" {
		return "AuthorizationHeaderMalformed", "Invalid SigV4 credential scope"
	}
	accessKey, dateStamp, region, service := credParts[0], credParts[1], credParts[2], credParts[3]
	if subtle.ConstantTimeCompare([]byte(accessKey), []byte(creds.AccessKey)) != 1 {
		return "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."
	}

	amzDate := strings.TrimSpace(r.Header.Get("X-Amz-Date"))
	if amzDate == "" {
		return "AccessDenied", "Missing X-Amz-Date header"
	}

	payloadHash := strings.TrimSpace(r.Header.Get("X-Amz-Content-Sha256"))
	if payloadHash == "" {
		sum := sha256.Sum256(body)
		payloadHash = hex.EncodeToString(sum[:])
	}

	// Build canonical URI and canonical query string.
	canonicalURI := awsCanonicalURI(r.URL.Path)
	canonicalQuery := awsCanonicalQuery(r.URL.Query())

	headerNames := strings.Split(signedHeaders, ";")
	var canonicalHeaders strings.Builder
	for _, hn := range headerNames {
		lhn := strings.ToLower(strings.TrimSpace(hn))
		var val string
		if lhn == "host" {
			val = strings.TrimSpace(r.Host)
		} else {
			vals := r.Header.Values(lhn)
			trimmed := make([]string, len(vals))
			for i, v := range vals {
				trimmed[i] = strings.Join(strings.Fields(v), " ")
			}
			val = strings.Join(trimmed, ",")
		}
		canonicalHeaders.WriteString(lhn)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(val)
		canonicalHeaders.WriteByte('\n')
	}

	canonicalRequest := strings.Join([]string{
		r.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonicalRequest))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crSum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+creds.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	expectedSig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	if subtle.ConstantTimeCompare([]byte(strings.ToLower(sigHex)), []byte(expectedSig)) != 1 {
		return "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided."
	}
	return "", ""
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsCanonicalURI(path string) string {
	if path == "" {
		return "/"
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = awsURIEncode(s)
	}
	return strings.Join(segs, "/")
}

func awsCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			pairs = append(pairs, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	return strings.Join(pairs, "&")
}

func awsURIEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
