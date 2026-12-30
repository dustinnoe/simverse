package aws

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
)

// ---------- S3 XML Types ----------

type xmlS3Owner struct {
	ID          string `xml:"ID"`
	DisplayName string `xml:"DisplayName"`
}

type xmlS3BucketEntry struct {
	Name         string `xml:"Name"`
	CreationDate string `xml:"CreationDate"`
}

type xmlListAllMyBucketsResult struct {
	XMLName xml.Name           `xml:"ListAllMyBucketsResult"`
	XMLNS   string             `xml:"xmlns,attr"`
	Owner   xmlS3Owner         `xml:"Owner"`
	Buckets []xmlS3BucketEntry `xml:"Buckets>Bucket"`
}

type xmlS3ObjectEntry struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
	StorageClass string `xml:"StorageClass"`
}

type xmlListBucketResult struct {
	XMLName     xml.Name           `xml:"ListBucketResult"`
	XMLNS       string             `xml:"xmlns,attr"`
	Name        string             `xml:"Name"`
	Prefix      string             `xml:"Prefix"`
	KeyCount    int                `xml:"KeyCount"`
	MaxKeys     int                `xml:"MaxKeys"`
	IsTruncated bool               `xml:"IsTruncated"`
	Contents    []xmlS3ObjectEntry `xml:"Contents"`
}

// ---------- S3 HTTP Handler ----------

func (t *Twin) handleS3(w http.ResponseWriter, r *http.Request, ident authIdentity, isS3Host bool) {
	path := r.URL.Path
	if !isS3Host {
		if path == "/s3" {
			path = "/"
		} else if strings.HasPrefix(path, "/s3/") {
			path = strings.TrimPrefix(path, "/s3")
		}
	}

	trimmed := strings.TrimPrefix(path, "/")
	if trimmed == "" {
		// Service root: GET / -> ListAllMyBucketsResult
		if r.Method != http.MethodGet {
			writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", path)
			return
		}
		t.handleS3ListBuckets(w, r)
		return
	}

	parts := strings.SplitN(trimmed, "/", 2)
	bucket := strings.TrimSpace(parts[0])
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}

	if key == "" {
		// Bucket operations: PUT / HEAD / DELETE / GET /{bucket}
		switch r.Method {
		case http.MethodGet:
			t.handleS3ListObjects(w, r, bucket)
		case http.MethodPut:
			t.handleS3CreateBucket(w, r, ident, bucket)
		case http.MethodHead:
			t.handleS3HeadBucket(w, r, bucket)
		case http.MethodDelete:
			t.handleS3DeleteBucket(w, r, ident, bucket)
		default:
			writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", path)
		}
		return
	}

	// Object operations: PUT / GET / HEAD / DELETE /{bucket}/{key}
	switch r.Method {
	case http.MethodPut:
		t.handleS3PutObject(w, r, ident, bucket, key)
	case http.MethodGet:
		t.handleS3GetObject(w, r, bucket, key, false)
	case http.MethodHead:
		t.handleS3GetObject(w, r, bucket, key, true)
	case http.MethodDelete:
		t.handleS3DeleteObject(w, r, ident, bucket, key)
	default:
		writeS3Error(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "The specified method is not allowed against this resource.", path)
	}
}

func (t *Twin) handleS3ListBuckets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/")
		return
	}
	recs, err := t.rs.List(ctx, kindS3Bucket)
	t.mu.Unlock()
	if err != nil {
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/")
		return
	}

	buckets := make([]xmlS3BucketEntry, 0, len(recs))
	for _, rec := range recs {
		var b S3Bucket
		if json.Unmarshal(rec.Payload, &b) == nil {
			buckets = append(buckets, xmlS3BucketEntry{
				Name:         b.Name,
				CreationDate: b.CreationDate,
			})
		}
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Name < buckets[j].Name })

	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(xmlListAllMyBucketsResult{
		XMLNS: nsS3,
		Owner: xmlS3Owner{
			ID:          meta.AccountID,
			DisplayName: "simverse",
		},
		Buckets: buckets,
	})
}

func (t *Twin) handleS3CreateBucket(w http.ResponseWriter, r *http.Request, ident authIdentity, bucket string) {
	if bucket == "" || strings.ContainsAny(bucket, " /\\") {
		writeS3Error(w, http.StatusBadRequest, "InvalidBucketName", "The specified bucket is not valid.", "/"+bucket)
		return
	}
	ctx := r.Context()
	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}
	var existing S3Bucket
	created := false
	if err := t.rs.Get(ctx, kindS3Bucket, bucket, &existing); errors.Is(err, store.ErrNotFound) {
		b := S3Bucket{
			Name:         bucket,
			CreationDate: store.NowUTC(),
			Region:       meta.Region,
		}
		if pErr := t.rs.Put(ctx, kindS3Bucket, bucket, b); pErr != nil {
			t.mu.Unlock()
			writeS3Error(w, http.StatusInternalServerError, "InternalError", pErr.Error(), "/"+bucket)
			return
		}
		created = true
	} else if err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}
	t.mu.Unlock()

	if created {
		t.emitTelemetry("audit", "info", "https", fmt.Sprintf("S3 CreateBucket %s", bucket), map[string]any{
			"action": "s3:CreateBucket",
			"bucket": bucket,
			"actor":  ident.Arn,
		})
	}

	w.Header().Set("Location", "/"+bucket)
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusOK)
}

func (t *Twin) handleS3HeadBucket(w http.ResponseWriter, r *http.Request, bucket string) {
	ctx := r.Context()
	t.mu.Lock()
	_, _ = t.ensureBootstrappedLocked(ctx)
	var b S3Bucket
	err := t.rs.Get(ctx, kindS3Bucket, bucket, &b)
	t.mu.Unlock()
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("x-amz-bucket-region", b.Region)
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusOK)
}

func (t *Twin) handleS3DeleteBucket(w http.ResponseWriter, r *http.Request, ident authIdentity, bucket string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}
	var b S3Bucket
	if err := t.rs.Get(ctx, kindS3Bucket, bucket, &b); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist", "/"+bucket)
			return
		}
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}
	// Check if bucket contains objects.
	if recs, err := t.rs.List(ctx, kindS3Object); err == nil {
		for _, rec := range recs {
			if strings.HasPrefix(rec.Key, bucket+"\x00") {
				t.mu.Unlock()
				writeS3Error(w, http.StatusConflict, "BucketNotEmpty", "The bucket you tried to delete is not empty", "/"+bucket)
				return
			}
		}
	}
	_, err := t.rs.Delete(ctx, kindS3Bucket, bucket)
	t.mu.Unlock()
	if err != nil {
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}

	t.emitTelemetry("audit", "warn", "https", fmt.Sprintf("S3 DeleteBucket %s", bucket), map[string]any{
		"action": "s3:DeleteBucket",
		"bucket": bucket,
		"actor":  ident.Arn,
	})
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleS3ListObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	ctx := r.Context()
	prefix := r.URL.Query().Get("prefix")
	maxKeys := 1000
	if mk, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("max-keys"))); err == nil && mk > 0 && mk <= 1000 {
		maxKeys = mk
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}
	var b S3Bucket
	if err := t.rs.Get(ctx, kindS3Bucket, bucket, &b); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist", "/"+bucket)
			return
		}
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}
	recs, err := t.rs.List(ctx, kindS3Object)
	t.mu.Unlock()
	if err != nil {
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket)
		return
	}

	entries := make([]xmlS3ObjectEntry, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, bucket+"\x00") {
			continue
		}
		var obj S3Object
		if json.Unmarshal(rec.Payload, &obj) != nil {
			continue
		}
		if prefix != "" && !strings.HasPrefix(obj.Key, prefix) {
			continue
		}
		entries = append(entries, xmlS3ObjectEntry{
			Key:          obj.Key,
			LastModified: obj.LastModified,
			ETag:         obj.ETag,
			Size:         obj.Size,
			StorageClass: "STANDARD",
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })

	truncated := false
	if len(entries) > maxKeys {
		entries = entries[:maxKeys]
		truncated = true
	}

	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(xmlListBucketResult{
		XMLNS:       nsS3,
		Name:        bucket,
		Prefix:      prefix,
		KeyCount:    len(entries),
		MaxKeys:     maxKeys,
		IsTruncated: truncated,
		Contents:    entries,
	})
}

func (t *Twin) handleS3PutObject(w http.ResponseWriter, r *http.Request, ident authIdentity, bucket, key string) {
	ctx := r.Context()
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeS3Error(w, http.StatusBadRequest, "IncompleteBody", err.Error(), "/"+bucket+"/"+key)
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}
	var b S3Bucket
	if err := t.rs.Get(ctx, kindS3Bucket, bucket, &b); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist", "/"+bucket)
			return
		}
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}

	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		ct = "application/octet-stream"
	}
	meta := make(map[string]string)
	for hdr, vals := range r.Header {
		lower := strings.ToLower(hdr)
		if strings.HasPrefix(lower, "x-amz-meta-") && len(vals) > 0 {
			meta[strings.TrimPrefix(lower, "x-amz-meta-")] = vals[0]
		}
	}
	sum := md5.Sum(body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	obj := S3Object{
		Bucket:       bucket,
		Key:          key,
		ContentType:  ct,
		ETag:         etag,
		Size:         int64(len(body)),
		Body:         body,
		Metadata:     meta,
		LastModified: store.NowUTC(),
	}
	err = t.rs.Put(ctx, kindS3Object, s3ObjectKey(bucket, key), obj)
	t.mu.Unlock()
	if err != nil {
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}

	t.emitTelemetry("audit", "info", "https", fmt.Sprintf("S3 PutObject s3://%s/%s (%d bytes)", bucket, key, len(body)), map[string]any{
		"action": "s3:PutObject",
		"bucket": bucket,
		"key":    key,
		"size":   len(body),
		"etag":   etag,
		"actor":  ident.Arn,
	})

	w.Header().Set("ETag", etag)
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusOK)
}

func (t *Twin) handleS3GetObject(w http.ResponseWriter, r *http.Request, bucket, key string, headOnly bool) {
	ctx := r.Context()
	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		if headOnly {
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		}
		return
	}
	var b S3Bucket
	if err := t.rs.Get(ctx, kindS3Bucket, bucket, &b); err != nil {
		t.mu.Unlock()
		if headOnly {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist", "/"+bucket)
		return
	}
	var obj S3Object
	err := t.rs.Get(ctx, kindS3Object, s3ObjectKey(bucket, key), &obj)
	t.mu.Unlock()
	if err != nil {
		if headOnly {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeS3Error(w, http.StatusNotFound, "NoSuchKey", "The specified key does not exist.", "/"+bucket+"/"+key)
			return
		}
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}

	w.Header().Set("Content-Type", firstNonEmpty(obj.ContentType, "application/octet-stream"))
	w.Header().Set("Content-Length", strconv.FormatInt(obj.Size, 10))
	w.Header().Set("ETag", obj.ETag)
	if ts, pErr := time.Parse(time.RFC3339, obj.LastModified); pErr == nil {
		w.Header().Set("Last-Modified", ts.UTC().Format(http.TimeFormat))
	}
	for k, v := range obj.Metadata {
		w.Header().Set("x-amz-meta-"+k, v)
	}
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusOK)
	if !headOnly {
		_, _ = w.Write(obj.Body)
	}
}

func (t *Twin) handleS3DeleteObject(w http.ResponseWriter, r *http.Request, ident authIdentity, bucket, key string) {
	ctx := r.Context()
	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}
	var b S3Bucket
	if err := t.rs.Get(ctx, kindS3Bucket, bucket, &b); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			writeS3Error(w, http.StatusNotFound, "NoSuchBucket", "The specified bucket does not exist", "/"+bucket)
			return
		}
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}
	_, err := t.rs.Delete(ctx, kindS3Object, s3ObjectKey(bucket, key))
	t.mu.Unlock()
	if err != nil {
		writeS3Error(w, http.StatusInternalServerError, "InternalError", err.Error(), "/"+bucket+"/"+key)
		return
	}

	t.emitTelemetry("audit", "info", "https", fmt.Sprintf("S3 DeleteObject s3://%s/%s", bucket, key), map[string]any{
		"action": "s3:DeleteObject",
		"bucket": bucket,
		"key":    key,
		"actor":  ident.Arn,
	})
	w.Header().Set("x-amz-request-id", newRequestID())
	w.WriteHeader(http.StatusNoContent)
}
