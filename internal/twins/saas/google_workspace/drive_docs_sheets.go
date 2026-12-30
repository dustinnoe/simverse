package google_workspace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	kindDriveFile       = "drive_file"
	kindDrivePermission = "drive_permission"
	kindDriveComment    = "drive_comment"
	kindSpreadsheet     = "sheets_spreadsheet"
	kindDocument        = "docs_document"

	mimeFolder      = "application/vnd.google-apps.folder"
	mimeSpreadsheet = "application/vnd.google-apps.spreadsheet"
	mimeDocument    = "application/vnd.google-apps.document"
	mimeForm        = "application/vnd.google-apps.form"
)

// ==================== Google Drive ====================

// DriveFile represents Google Drive v3 file metadata.
type DriveFile struct {
	Kind         string   `json:"kind"`
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	MimeType     string   `json:"mimeType"`
	Parents      []string `json:"parents,omitempty"`
	Trashed      bool     `json:"trashed"`
	Description  string   `json:"description,omitempty"`
	Size         string   `json:"size,omitempty"`
	WebViewLink  string   `json:"webViewLink,omitempty"`
	CreatedTime  string   `json:"createdTime,omitempty"`
	ModifiedTime string   `json:"modifiedTime,omitempty"`
}

type driveFileRecord struct {
	File          DriveFile `json:"file"`
	ContentBase64 string    `json:"content_base64,omitempty"`
}

// DrivePermission represents a Drive v3 file sharing permission.
type DrivePermission struct {
	Kind         string `json:"kind"`
	ID           string `json:"id"`
	Type         string `json:"type"`
	Role         string `json:"role"`
	EmailAddress string `json:"emailAddress,omitempty"`
	Domain       string `json:"domain,omitempty"`
	DisplayName  string `json:"displayName,omitempty"`
}

// DriveUser represents a comment author in Drive.
type DriveUser struct {
	Kind         string `json:"kind"`
	DisplayName  string `json:"displayName"`
	EmailAddress string `json:"emailAddress,omitempty"`
}

// DriveComment represents a comment on a Drive file.
type DriveComment struct {
	Kind         string     `json:"kind"`
	ID           string     `json:"id"`
	Content      string     `json:"content"`
	Author       *DriveUser `json:"author,omitempty"`
	Resolved     bool       `json:"resolved,omitempty"`
	CreatedTime  string     `json:"createdTime"`
	ModifiedTime string     `json:"modifiedTime"`
}

func (t *Twin) registerDriveFileLocked(ctx context.Context, id, name, mimeType string, parents []string, content []byte) DriveFile {
	now := store.NowUTC()
	var existing driveFileRecord
	if err := t.repo.Get(ctx, kindDriveFile, id, &existing); err == nil {
		if name != "" {
			existing.File.Name = name
		}
		if mimeType != "" {
			existing.File.MimeType = mimeType
		}
		if len(parents) > 0 {
			existing.File.Parents = parents
		}
		if content != nil {
			existing.ContentBase64 = base64.StdEncoding.EncodeToString(content)
			existing.File.Size = strconv.Itoa(len(content))
		}
		existing.File.ModifiedTime = now
		_ = t.repo.Put(ctx, kindDriveFile, id, existing)
		return existing.File
	}

	f := DriveFile{
		Kind:         "drive#file",
		ID:           id,
		Name:         name,
		MimeType:     mimeType,
		Parents:      parents,
		Size:         strconv.Itoa(len(content)),
		WebViewLink:  fmt.Sprintf("https://drive.googleapis.%s/file/d/%s/view", t.tld, id),
		CreatedTime:  now,
		ModifiedTime: now,
	}
	rec := driveFileRecord{
		File: f,
	}
	if len(content) > 0 {
		rec.ContentBase64 = base64.StdEncoding.EncodeToString(content)
	}
	_ = t.repo.Put(ctx, kindDriveFile, id, rec)
	ownerPerm := DrivePermission{
		Kind:         "drive#permission",
		ID:           "owner-" + id,
		Type:         "user",
		Role:         "owner",
		EmailAddress: "admin@simverse.local",
		DisplayName:  "Admin",
	}
	_ = t.repo.Put(ctx, kindDrivePermission, id+"/"+ownerPerm.ID, ownerPerm)
	return f
}

func (t *Twin) handleDrive(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	cred, ok := t.authenticate(w, r, allowAPIKey)
	if !ok {
		return
	}

	isUpload := strings.HasPrefix(path, "/upload/drive/v3/")
	var sub string
	switch {
	case isUpload:
		sub = strings.TrimSuffix(strings.TrimPrefix(path, "/upload/drive/v3"), "/")
	case strings.HasPrefix(path, "/drive/v3"):
		sub = strings.TrimSuffix(strings.TrimPrefix(path, "/drive/v3"), "/")
	default:
		writeGoogleError(w, http.StatusNotFound, "Drive endpoint not found.", "NOT_FOUND")
		return
	}

	switch {
	case sub == "/files":
		switch r.Method {
		case http.MethodGet:
			t.driveListFiles(w, r)
		case http.MethodPost:
			t.driveCreateFile(w, r)
		default:
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
		}
	case strings.HasPrefix(sub, "/files/"):
		rest := strings.TrimPrefix(sub, "/files/")
		parts := strings.Split(rest, "/")
		fileID := unescapeSegment(parts[0])
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				t.driveGetFile(w, r, fileID)
			case http.MethodPatch:
				t.driveUpdateFile(w, r, fileID)
			case http.MethodDelete:
				t.driveDeleteFile(w, r, fileID)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
			return
		}
		switch parts[1] {
		case "permissions":
			if len(parts) == 2 {
				switch r.Method {
				case http.MethodGet:
					t.driveListPermissions(w, r, fileID)
				case http.MethodPost:
					t.driveCreatePermission(w, r, fileID)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
			if len(parts) == 3 {
				permID := unescapeSegment(parts[2])
				switch r.Method {
				case http.MethodGet:
					t.driveGetPermission(w, r, fileID, permID)
				case http.MethodDelete:
					t.driveDeletePermission(w, r, fileID, permID)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
		case "comments":
			if len(parts) == 2 {
				switch r.Method {
				case http.MethodGet:
					t.driveListComments(w, r, fileID)
				case http.MethodPost:
					t.driveCreateComment(w, r, fileID, cred)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
			if len(parts) == 3 {
				commentID := unescapeSegment(parts[2])
				switch r.Method {
				case http.MethodGet:
					t.driveGetComment(w, r, fileID, commentID)
				case http.MethodDelete:
					t.driveDeleteComment(w, r, fileID, commentID)
				default:
					writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				}
				return
			}
		}
		writeGoogleError(w, http.StatusNotFound, "Drive endpoint not found.", "NOT_FOUND")
	default:
		writeGoogleError(w, http.StatusNotFound, "Drive endpoint not found.", "NOT_FOUND")
	}
}

var (
	reDriveClauseAnd     = regexp.MustCompile(`(?i)\s+and\s+`)
	reDriveNameContains  = regexp.MustCompile(`(?i)^name\s+contains\s+['"]([^'"]*)['"]$`)
	reDriveNameEq        = regexp.MustCompile(`(?i)^name\s*(=|!=)\s*['"]([^'"]*)['"]$`)
	reDriveMime          = regexp.MustCompile(`(?i)^mimeType\s*(=|!=|contains)\s*['"]([^'"]*)['"]$`)
	reDriveInParents     = regexp.MustCompile(`(?i)^['"]([^'"]+)['"]\s+in\s+parents$`)
	reDriveTrashed       = regexp.MustCompile(`(?i)^trashed\s*(=|!=)\s*(true|false)$`)
	reDriveFullText      = regexp.MustCompile(`(?i)^fullText\s+contains\s+['"]([^'"]*)['"]$`)
)

func matchesDriveQuery(rec driveFileRecord, q string) bool {
	q = strings.TrimSpace(q)
	if q == "" {
		return true
	}
	f := rec.File
	clauses := reDriveClauseAnd.Split(q, -1)
	for _, clause := range clauses {
		c := strings.TrimSpace(strings.Trim(clause, "()"))
		if c == "" {
			continue
		}
		if m := reDriveNameContains.FindStringSubmatch(c); m != nil {
			if !strings.Contains(strings.ToLower(f.Name), strings.ToLower(m[1])) {
				return false
			}
			continue
		}
		if m := reDriveNameEq.FindStringSubmatch(c); m != nil {
			eq := strings.EqualFold(f.Name, m[2])
			if (m[1] == "=" && !eq) || (m[1] == "!=" && eq) {
				return false
			}
			continue
		}
		if m := reDriveMime.FindStringSubmatch(c); m != nil {
			op := strings.ToLower(m[1])
			val := strings.ToLower(m[2])
			cur := strings.ToLower(f.MimeType)
			switch op {
			case "=":
				if cur != val {
					return false
				}
			case "!=":
				if cur == val {
					return false
				}
			case "contains":
				if !strings.Contains(cur, val) {
					return false
				}
			}
			continue
		}
		if m := reDriveInParents.FindStringSubmatch(c); m != nil {
			found := false
			for _, p := range f.Parents {
				if p == m[1] {
					found = true
					break
				}
			}
			if !found {
				return false
			}
			continue
		}
		if m := reDriveTrashed.FindStringSubmatch(c); m != nil {
			want := strings.EqualFold(m[2], "true")
			if m[1] == "=" && f.Trashed != want {
				return false
			}
			if m[1] == "!=" && f.Trashed == want {
				return false
			}
			continue
		}
		if m := reDriveFullText.FindStringSubmatch(c); m != nil {
			needle := strings.ToLower(m[1])
			raw, _ := base64.StdEncoding.DecodeString(rec.ContentBase64)
			if !strings.Contains(strings.ToLower(f.Name), needle) &&
				!strings.Contains(strings.ToLower(f.Description), needle) &&
				!strings.Contains(strings.ToLower(string(raw)), needle) {
				return false
			}
			continue
		}
	}
	return true
}

func (t *Twin) driveListFiles(w http.ResponseWriter, r *http.Request) {
	recs, err := t.repo.List(r.Context(), kindDriveFile)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	q := r.URL.Query().Get("q")
	pageSize := saasutil.IntQuery(r, "pageSize", 100, 1000)

	files := make([]DriveFile, 0, len(recs))
	for _, rec := range recs {
		var dfr driveFileRecord
		if err := json.Unmarshal(rec.Payload, &dfr); err != nil {
			continue
		}
		if matchesDriveQuery(dfr, q) {
			files = append(files, dfr.File)
		}
	}
	if len(files) > pageSize {
		files = files[:pageSize]
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":  "drive#fileList",
		"files": files,
	})
}

type driveFileInput struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	MimeType    string   `json:"mimeType"`
	Parents     []string `json:"parents"`
	Description string   `json:"description"`
	Trashed     *bool    `json:"trashed"`
	Content     string   `json:"content"`
}

func parseDriveUpload(r *http.Request) (driveFileInput, []byte, error) {
	uploadType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("uploadType")))
	ct := r.Header.Get("Content-Type")
	mediaType, params, _ := mime.ParseMediaType(ct)

	if uploadType == "multipart" || strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return driveFileInput{}, nil, errors.New("missing multipart boundary")
		}
		mr := multipart.NewReader(r.Body, boundary)
		var meta driveFileInput
		var content []byte
		partIdx := 0
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return driveFileInput{}, nil, err
			}
			data, err := io.ReadAll(io.LimitReader(part, 16<<20))
			_ = part.Close()
			if err != nil {
				return driveFileInput{}, nil, err
			}
			pct := strings.ToLower(part.Header.Get("Content-Type"))
			if partIdx == 0 && (strings.Contains(pct, "application/json") || strings.HasPrefix(strings.TrimSpace(string(data)), "{")) {
				if err := json.Unmarshal(data, &meta); err != nil {
					return driveFileInput{}, nil, err
				}
			} else {
				content = data
				if meta.MimeType == "" && pct != "" {
					meta.MimeType = pct
				}
			}
			partIdx++
		}
		return meta, content, nil
	}

	if uploadType == "media" || (mediaType != "" && !strings.Contains(strings.ToLower(mediaType), "application/json")) {
		data, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		if err != nil {
			return driveFileInput{}, nil, err
		}
		meta := driveFileInput{
			Name:     strings.TrimSpace(r.URL.Query().Get("name")),
			MimeType: mediaType,
		}
		return meta, data, nil
	}

	var meta driveFileInput
	if err := saasutil.DecodeJSON(r, &meta); err != nil && !errors.Is(err, io.EOF) {
		return driveFileInput{}, nil, err
	}
	var content []byte
	if meta.Content != "" {
		content = []byte(meta.Content)
	}
	return meta, content, nil
}

func (t *Twin) driveCreateFile(w http.ResponseWriter, r *http.Request) {
	meta, content, err := parseDriveUpload(r)
	if err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Malformed Drive upload request: "+err.Error(), "INVALID_ARGUMENT")
		return
	}
	id := strings.TrimSpace(meta.ID)
	if id == "" {
		id = saasutil.RandomID("file_", 8)
	}
	name := strings.TrimSpace(meta.Name)
	if name == "" {
		name = "Untitled"
	}
	mimeType := strings.TrimSpace(meta.MimeType)
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	t.mu.Lock()
	f := t.registerDriveFileLocked(r.Context(), id, name, mimeType, meta.Parents, content)
	if meta.Description != "" || (meta.Trashed != nil && *meta.Trashed) {
		var rec driveFileRecord
		if err := t.repo.Get(r.Context(), kindDriveFile, id, &rec); err == nil {
			rec.File.Description = meta.Description
			if meta.Trashed != nil {
				rec.File.Trashed = *meta.Trashed
			}
			_ = t.repo.Put(r.Context(), kindDriveFile, id, rec)
			f = rec.File
		}
	}
	t.mu.Unlock()

	saasutil.WriteJSON(w, http.StatusOK, f)
}

func (t *Twin) driveGetFile(w http.ResponseWriter, r *http.Request, fileID string) {
	var rec driveFileRecord
	if err := t.repo.Get(r.Context(), kindDriveFile, fileID, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if strings.EqualFold(r.URL.Query().Get("alt"), "media") {
		raw, _ := base64.StdEncoding.DecodeString(rec.ContentBase64)
		// If it's a Google Doc without binary content, export its plain text nicely.
		if len(raw) == 0 && rec.File.MimeType == mimeDocument {
			var docRec documentRecord
			if err := t.repo.Get(r.Context(), kindDocument, fileID, &docRec); err == nil {
				raw = []byte(docRec.PlainText)
			}
		}
		ct := rec.File.MimeType
		if ct == "" || strings.HasPrefix(ct, "application/vnd.google-apps.") {
			ct = "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, rec.File)
}

func (t *Twin) driveUpdateFile(w http.ResponseWriter, r *http.Request, fileID string) {
	meta, content, err := parseDriveUpload(r)
	if err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Malformed update payload: "+err.Error(), "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var rec driveFileRecord
	if err := t.repo.Get(r.Context(), kindDriveFile, fileID, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	if meta.Name != "" {
		rec.File.Name = meta.Name
	}
	if meta.MimeType != "" {
		rec.File.MimeType = meta.MimeType
	}
	if meta.Description != "" {
		rec.File.Description = meta.Description
	}
	if meta.Trashed != nil {
		rec.File.Trashed = *meta.Trashed
	}
	if len(meta.Parents) > 0 {
		rec.File.Parents = meta.Parents
	}
	if addP := strings.TrimSpace(r.URL.Query().Get("addParents")); addP != "" {
		for _, p := range strings.Split(addP, ",") {
			rec.File.Parents = uniqueStrings(append(rec.File.Parents, strings.TrimSpace(p)))
		}
	}
	if remP := strings.TrimSpace(r.URL.Query().Get("removeParents")); remP != "" {
		remSet := make(map[string]bool)
		for _, p := range strings.Split(remP, ",") {
			remSet[strings.TrimSpace(p)] = true
		}
		next := make([]string, 0, len(rec.File.Parents))
		for _, p := range rec.File.Parents {
			if !remSet[p] {
				next = append(next, p)
			}
		}
		rec.File.Parents = next
	}
	if content != nil {
		rec.ContentBase64 = base64.StdEncoding.EncodeToString(content)
		rec.File.Size = strconv.Itoa(len(content))
	}
	rec.File.ModifiedTime = store.NowUTC()

	if err := t.repo.Put(r.Context(), kindDriveFile, fileID, rec); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	// Propagate rename to synced Sheet or Doc.
	if meta.Name != "" {
		if rec.File.MimeType == mimeSpreadsheet {
			var sRec spreadsheetRecord
			if err := t.repo.Get(r.Context(), kindSpreadsheet, fileID, &sRec); err == nil {
				sRec.Spreadsheet.Properties.Title = meta.Name
				_ = t.repo.Put(r.Context(), kindSpreadsheet, fileID, sRec)
			}
		} else if rec.File.MimeType == mimeDocument {
			var dRec documentRecord
			if err := t.repo.Get(r.Context(), kindDocument, fileID, &dRec); err == nil {
				dRec.Title = meta.Name
				_ = t.repo.Put(r.Context(), kindDocument, fileID, dRec)
			}
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, rec.File)
}

func (t *Twin) driveDeleteFile(w http.ResponseWriter, r *http.Request, fileID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	deleted, err := t.repo.Delete(r.Context(), kindDriveFile, fileID)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
		return
	}
	// Clean up linked Sheet, Doc, permissions, and comments.
	_, _ = t.repo.Delete(r.Context(), kindSpreadsheet, fileID)
	_, _ = t.repo.Delete(r.Context(), kindDocument, fileID)
	if perms, err := t.repo.List(r.Context(), kindDrivePermission); err == nil {
		for _, p := range perms {
			if strings.HasPrefix(p.Key, fileID+"/") {
				_, _ = t.repo.Delete(r.Context(), kindDrivePermission, p.Key)
			}
		}
	}
	if comments, err := t.repo.List(r.Context(), kindDriveComment); err == nil {
		for _, c := range comments {
			if strings.HasPrefix(c.Key, fileID+"/") {
				_, _ = t.repo.Delete(r.Context(), kindDriveComment, c.Key)
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) driveFileExists(ctx context.Context, fileID string) bool {
	var rec driveFileRecord
	return t.repo.Get(ctx, kindDriveFile, fileID, &rec) == nil
}

func (t *Twin) driveListPermissions(w http.ResponseWriter, r *http.Request, fileID string) {
	if !t.driveFileExists(r.Context(), fileID) {
		writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
		return
	}
	recs, err := t.repo.List(r.Context(), kindDrivePermission)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	prefix := fileID + "/"
	out := make([]DrivePermission, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var p DrivePermission
		if err := json.Unmarshal(rec.Payload, &p); err == nil {
			out = append(out, p)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":        "drive#permissionList",
		"permissions": out,
	})
}

func (t *Twin) driveCreatePermission(w http.ResponseWriter, r *http.Request, fileID string) {
	if !t.driveFileExists(r.Context(), fileID) {
		writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
		return
	}
	var p DrivePermission
	if err := saasutil.DecodeJSON(r, &p); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	if p.Type == "" || p.Role == "" {
		writeGoogleError(w, http.StatusBadRequest, "Permission type and role are required.", "INVALID_ARGUMENT")
		return
	}
	if p.ID == "" {
		p.ID = saasutil.RandomID("perm_", 8)
	}
	p.Kind = "drive#permission"

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindDrivePermission, fileID+"/"+p.ID, p)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, p)
}

func (t *Twin) driveGetPermission(w http.ResponseWriter, r *http.Request, fileID, permID string) {
	var p DrivePermission
	if err := t.repo.Get(r.Context(), kindDrivePermission, fileID+"/"+permID, &p); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Permission not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, p)
}

func (t *Twin) driveDeletePermission(w http.ResponseWriter, r *http.Request, fileID, permID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindDrivePermission, fileID+"/"+permID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Permission not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) driveListComments(w http.ResponseWriter, r *http.Request, fileID string) {
	if !t.driveFileExists(r.Context(), fileID) {
		writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
		return
	}
	recs, err := t.repo.List(r.Context(), kindDriveComment)
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	prefix := fileID + "/"
	out := make([]DriveComment, 0)
	for _, rec := range recs {
		if !strings.HasPrefix(rec.Key, prefix) {
			continue
		}
		var c DriveComment
		if err := json.Unmarshal(rec.Payload, &c); err == nil {
			out = append(out, c)
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"kind":     "drive#commentList",
		"comments": out,
	})
}

func (t *Twin) driveCreateComment(w http.ResponseWriter, r *http.Request, fileID string, cred saasutil.Credential) {
	if !t.driveFileExists(r.Context(), fileID) {
		writeGoogleError(w, http.StatusNotFound, "File not found: "+fileID, "NOT_FOUND")
		return
	}
	var req struct {
		Content string `json:"content"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeGoogleError(w, http.StatusBadRequest, "Comment content is required.", "INVALID_ARGUMENT")
		return
	}
	email := cred.Email
	if email == "" {
		email = "admin@simverse.local"
	}
	now := store.NowUTC()
	c := DriveComment{
		Kind:    "drive#comment",
		ID:      saasutil.RandomID("cmt_", 8),
		Content: req.Content,
		Author: &DriveUser{
			Kind:         "drive#user",
			DisplayName:  email,
			EmailAddress: email,
		},
		CreatedTime:  now,
		ModifiedTime: now,
	}

	t.mu.Lock()
	err := t.repo.Put(r.Context(), kindDriveComment, fileID+"/"+c.ID, c)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) driveGetComment(w http.ResponseWriter, r *http.Request, fileID, commentID string) {
	var c DriveComment
	if err := t.repo.Get(r.Context(), kindDriveComment, fileID+"/"+commentID, &c); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Comment not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, c)
}

func (t *Twin) driveDeleteComment(w http.ResponseWriter, r *http.Request, fileID, commentID string) {
	t.mu.Lock()
	deleted, err := t.repo.Delete(r.Context(), kindDriveComment, fileID+"/"+commentID)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if !deleted {
		writeGoogleError(w, http.StatusNotFound, "Comment not found.", "NOT_FOUND")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ==================== Google Sheets ====================

// SpreadsheetProperties holds spreadsheet-level metadata.
type SpreadsheetProperties struct {
	Title    string `json:"title"`
	Locale   string `json:"locale,omitempty"`
	TimeZone string `json:"timeZone,omitempty"`
}

// GridProperties holds sheet dimensions.
type GridProperties struct {
	RowCount    int `json:"rowCount"`
	ColumnCount int `json:"columnCount"`
}

// SheetProperties holds per-tab metadata inside a spreadsheet.
type SheetProperties struct {
	SheetID        int            `json:"sheetId"`
	Title          string         `json:"title"`
	Index          int            `json:"index"`
	SheetType      string         `json:"sheetType,omitempty"`
	GridProperties GridProperties `json:"gridProperties"`
}

// Sheet represents a single tab within a Spreadsheet.
type Sheet struct {
	Properties SheetProperties `json:"properties"`
}

// Spreadsheet represents a Google Sheets v4 spreadsheet resource.
type Spreadsheet struct {
	SpreadsheetID  string                `json:"spreadsheetId"`
	Properties     SpreadsheetProperties `json:"properties"`
	Sheets         []Sheet               `json:"sheets"`
	SpreadsheetURL string                `json:"spreadsheetUrl"`
}

type spreadsheetRecord struct {
	Spreadsheet Spreadsheet        `json:"spreadsheet"`
	Data        map[string][][]any `json:"data"`
	NextSheetID int                `json:"next_sheet_id"`
}

func (t *Twin) handleSheets(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead || strings.HasSuffix(path, "/values:batchGet")
	if _, ok := t.authenticate(w, r, allowAPIKey); !ok {
		return
	}

	const prefix = "/v4/spreadsheets"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Sheets endpoint not found.", "NOT_FOUND")
		return
	}
	sub := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")

	if sub == "" {
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.sheetsCreate(w, r)
		return
	}

	rest := strings.TrimPrefix(sub, "/")

	// Check /:batchUpdate on spreadsheet: /v4/spreadsheets/{id}:batchUpdate
	if strings.HasSuffix(rest, ":batchUpdate") && !strings.Contains(rest, "/") {
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		id := unescapeSegment(strings.TrimSuffix(rest, ":batchUpdate"))
		t.sheetsBatchUpdate(w, r, id)
		return
	}

	parts := strings.SplitN(rest, "/", 3)
	sheetID := unescapeSegment(parts[0])
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.sheetsGet(w, r, sheetID)
		return
	}

	if parts[1] == "values:batchGet" && len(parts) == 2 {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.sheetsBatchGetValues(w, r, sheetID)
		return
	}

	if parts[1] == "values" && len(parts) == 3 {
		rawRange := unescapeSegment(parts[2])
		switch {
		case strings.HasSuffix(rawRange, ":append"):
			if r.Method != http.MethodPost {
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				return
			}
			rng := strings.TrimSuffix(rawRange, ":append")
			t.sheetsAppendValues(w, r, sheetID, rng)
		case strings.HasSuffix(rawRange, ":clear"):
			if r.Method != http.MethodPost {
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
				return
			}
			rng := strings.TrimSuffix(rawRange, ":clear")
			t.sheetsClearValues(w, r, sheetID, rng)
		default:
			switch r.Method {
			case http.MethodGet:
				t.sheetsGetValues(w, r, sheetID, rawRange)
			case http.MethodPut:
				t.sheetsUpdateValues(w, r, sheetID, rawRange)
			default:
				writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			}
		}
		return
	}

	writeGoogleError(w, http.StatusNotFound, "Sheets endpoint not found.", "NOT_FOUND")
}

func (t *Twin) createSpreadsheetLocked(ctx context.Context, id, title string, sheets []Sheet, initialData map[string][][]any) (spreadsheetRecord, error) {
	if id == "" {
		id = saasutil.RandomID("ss_", 8)
	}
	if strings.TrimSpace(title) == "" {
		title = "Untitled spreadsheet"
	}
	if len(sheets) == 0 {
		sheets = []Sheet{
			{
				Properties: SheetProperties{
					SheetID:        0,
					Title:          "Sheet1",
					Index:          0,
					SheetType:      "GRID",
					GridProperties: GridProperties{RowCount: 1000, ColumnCount: 26},
				},
			},
		}
	}
	maxID := 0
	data := make(map[string][][]any, len(sheets))
	for i := range sheets {
		if sheets[i].Properties.Title == "" {
			sheets[i].Properties.Title = fmt.Sprintf("Sheet%d", i+1)
		}
		if sheets[i].Properties.SheetType == "" {
			sheets[i].Properties.SheetType = "GRID"
		}
		if sheets[i].Properties.GridProperties.RowCount == 0 {
			sheets[i].Properties.GridProperties.RowCount = 1000
		}
		if sheets[i].Properties.GridProperties.ColumnCount == 0 {
			sheets[i].Properties.GridProperties.ColumnCount = 26
		}
		sheets[i].Properties.Index = i
		if i > 0 && sheets[i].Properties.SheetID == 0 {
			maxID++
			sheets[i].Properties.SheetID = maxID
		} else if sheets[i].Properties.SheetID > maxID {
			maxID = sheets[i].Properties.SheetID
		}
		if initialData != nil && initialData[sheets[i].Properties.Title] != nil {
			data[sheets[i].Properties.Title] = initialData[sheets[i].Properties.Title]
		} else {
			data[sheets[i].Properties.Title] = [][]any{}
		}
	}

	rec := spreadsheetRecord{
		Spreadsheet: Spreadsheet{
			SpreadsheetID: id,
			Properties: SpreadsheetProperties{
				Title:    title,
				Locale:   "en_US",
				TimeZone: "Etc/UTC",
			},
			Sheets:         sheets,
			SpreadsheetURL: fmt.Sprintf("https://sheets.googleapis.%s/spreadsheets/d/%s/edit", t.tld, id),
		},
		Data:        data,
		NextSheetID: maxID + 1,
	}
	if err := t.repo.Put(ctx, kindSpreadsheet, id, rec); err != nil {
		return rec, err
	}
	// Sync spreadsheet metadata to Google Drive!
	t.registerDriveFileLocked(ctx, id, title, mimeSpreadsheet, nil, nil)
	return rec, nil
}

func (t *Twin) sheetsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SpreadsheetID string                `json:"spreadsheetId"`
		Properties    SpreadsheetProperties `json:"properties"`
		Sheets        []Sheet               `json:"sheets"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	rec, err := t.createSpreadsheetLocked(r.Context(), req.SpreadsheetID, req.Properties.Title, req.Sheets, nil)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, rec.Spreadsheet)
}

func (t *Twin) sheetsGet(w http.ResponseWriter, r *http.Request, id string) {
	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, rec.Spreadsheet)
}

// a1Range holds 0-based inclusive bounds (-1 means unbounded end).
type a1Range struct {
	Sheet    string
	StartRow int
	StartCol int
	EndRow   int
	EndCol   int
}

func colLettersToIndex(letters string) (int, bool) {
	if letters == "" {
		return 0, false
	}
	idx := 0
	for i := 0; i < len(letters); i++ {
		ch := letters[i]
		if ch >= 'a' && ch <= 'z' {
			ch = ch - 'a' + 'A'
		}
		if ch < 'A' || ch > 'Z' {
			return 0, false
		}
		idx = idx*26 + int(ch-'A'+1)
	}
	return idx - 1, true
}

func indexToColLetters(idx int) string {
	if idx < 0 {
		idx = 0
	}
	var out []byte
	for idx >= 0 {
		out = append([]byte{byte('A' + (idx % 26))}, out...)
		idx = idx/26 - 1
	}
	return string(out)
}

var reCellRef = regexp.MustCompile(`^([A-Za-z]*)(\d*)$`)

func parseCellRef(ref string) (col int, hasCol bool, row int, hasRow bool, ok bool) {
	ref = strings.TrimSpace(strings.ReplaceAll(ref, "$", ""))
	if ref == "" {
		return 0, false, 0, false, false
	}
	m := reCellRef.FindStringSubmatch(ref)
	if m == nil || (m[1] == "" && m[2] == "") {
		return 0, false, 0, false, false
	}
	if m[1] != "" {
		c, valid := colLettersToIndex(m[1])
		if !valid {
			return 0, false, 0, false, false
		}
		col = c
		hasCol = true
	}
	if m[2] != "" {
		r, err := strconv.Atoi(m[2])
		if err != nil || r <= 0 {
			return 0, false, 0, false, false
		}
		row = r - 1
		hasRow = true
	}
	return col, hasCol, row, hasRow, true
}

func parseA1Range(raw string, defaultSheet string, existingSheets []Sheet) (a1Range, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return a1Range{Sheet: defaultSheet, StartRow: 0, StartCol: 0, EndRow: -1, EndCol: -1}, nil
	}

	sheetName := defaultSheet
	cellPart := raw

	if bang := strings.Index(raw, "!"); bang >= 0 {
		sheetName = strings.Trim(strings.TrimSpace(raw[:bang]), "'")
		cellPart = strings.TrimSpace(raw[bang+1:])
	} else {
		// Check if the entire string matches an existing sheet title (e.g. "Sheet1").
		trimmed := strings.Trim(raw, "'")
		for _, s := range existingSheets {
			if strings.EqualFold(s.Properties.Title, trimmed) {
				return a1Range{
					Sheet:    s.Properties.Title,
					StartRow: 0,
					StartCol: 0,
					EndRow:   -1,
					EndCol:   -1,
				}, nil
			}
		}
	}

	// Canonicalize sheet name casing against existing sheets.
	foundSheet := false
	for _, s := range existingSheets {
		if strings.EqualFold(s.Properties.Title, sheetName) {
			sheetName = s.Properties.Title
			foundSheet = true
			break
		}
	}
	if !foundSheet {
		return a1Range{}, fmt.Errorf("unable to parse range: unknown sheet %q", sheetName)
	}

	if cellPart == "" {
		return a1Range{Sheet: sheetName, StartRow: 0, StartCol: 0, EndRow: -1, EndCol: -1}, nil
	}

	rng := a1Range{Sheet: sheetName, StartRow: 0, StartCol: 0, EndRow: -1, EndCol: -1}
	halves := strings.SplitN(cellPart, ":", 2)
	c1, hasC1, r1, hasR1, ok1 := parseCellRef(halves[0])
	if !ok1 {
		return a1Range{}, fmt.Errorf("invalid A1 range %q", raw)
	}
	if hasC1 {
		rng.StartCol = c1
	}
	if hasR1 {
		rng.StartRow = r1
	}
	if len(halves) == 1 {
		if hasC1 {
			rng.EndCol = c1
		}
		if hasR1 {
			rng.EndRow = r1
		}
		return rng, nil
	}
	c2, hasC2, r2, hasR2, ok2 := parseCellRef(halves[1])
	if !ok2 {
		return a1Range{}, fmt.Errorf("invalid A1 range %q", raw)
	}
	if hasC2 {
		rng.EndCol = c2
	}
	if hasR2 {
		rng.EndRow = r2
	}
	return rng, nil
}

func formatA1Range(sheet string, startRow, startCol, endRow, endCol int) string {
	sName := sheet
	if strings.ContainsAny(sName, " !'") {
		sName = "'" + sName + "'"
	}
	if endRow < startRow {
		endRow = startRow
	}
	if endCol < startCol {
		endCol = startCol
	}
	return fmt.Sprintf("%s!%s%d:%s%d", sName, indexToColLetters(startCol), startRow+1, indexToColLetters(endCol), endRow+1)
}

func readRangeValues(grid [][]any, rng a1Range) [][]any {
	if len(grid) == 0 {
		return [][]any{}
	}
	maxRow := len(grid) - 1
	endRow := rng.EndRow
	if endRow < 0 || endRow > maxRow {
		endRow = maxRow
	}
	if rng.StartRow > endRow {
		return [][]any{}
	}
	out := make([][]any, 0, endRow-rng.StartRow+1)
	for r := rng.StartRow; r <= endRow; r++ {
		srcRow := grid[r]
		if rng.StartCol >= len(srcRow) {
			out = append(out, []any{})
			continue
		}
		endCol := rng.EndCol
		if endCol < 0 || endCol >= len(srcRow) {
			endCol = len(srcRow) - 1
		}
		rowCopy := make([]any, 0, endCol-rng.StartCol+1)
		for c := rng.StartCol; c <= endCol; c++ {
			rowCopy = append(rowCopy, srcRow[c])
		}
		out = append(out, rowCopy)
	}
	// Trim trailing completely empty rows.
	for len(out) > 0 && isRowEmpty(out[len(out)-1]) {
		out = out[:len(out)-1]
	}
	return out
}

func isRowEmpty(row []any) bool {
	for _, cell := range row {
		if cell != nil && fmt.Sprint(cell) != "" {
			return false
		}
	}
	return true
}

func writeRangeValues(grid [][]any, startRow, startCol int, values [][]any) (updated [][]any, rows, cols, cells int) {
	updated = grid
	for rOff, row := range values {
		targetR := startRow + rOff
		for len(updated) <= targetR {
			updated = append(updated, []any{})
		}
		if len(row) > cols {
			cols = len(row)
		}
		for cOff, val := range row {
			targetC := startCol + cOff
			for len(updated[targetR]) <= targetC {
				updated[targetR] = append(updated[targetR], "")
			}
			updated[targetR][targetC] = val
			cells++
		}
		rows++
	}
	return updated, rows, cols, cells
}

func (t *Twin) sheetsGetValues(w http.ResponseWriter, r *http.Request, id, rawRange string) {
	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	defaultSheet := rec.Spreadsheet.Sheets[0].Properties.Title
	rng, err := parseA1Range(rawRange, defaultSheet, rec.Spreadsheet.Sheets)
	if err != nil {
		writeGoogleError(w, http.StatusBadRequest, err.Error(), "INVALID_ARGUMENT")
		return
	}
	vals := readRangeValues(rec.Data[rng.Sheet], rng)
	endRow := rng.StartRow + len(vals) - 1
	maxCols := 0
	for _, row := range vals {
		if len(row) > maxCols {
			maxCols = len(row)
		}
	}
	endCol := rng.StartCol + maxCols - 1
	respRange := rawRange
	if len(vals) > 0 {
		respRange = formatA1Range(rng.Sheet, rng.StartRow, rng.StartCol, endRow, endCol)
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"range":          respRange,
		"majorDimension": "ROWS",
		"values":         vals,
	})
}

func (t *Twin) sheetsUpdateValues(w http.ResponseWriter, r *http.Request, id, rawRange string) {
	var req struct {
		Values [][]any `json:"values"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	defaultSheet := rec.Spreadsheet.Sheets[0].Properties.Title
	rng, err := parseA1Range(rawRange, defaultSheet, rec.Spreadsheet.Sheets)
	if err != nil {
		writeGoogleError(w, http.StatusBadRequest, err.Error(), "INVALID_ARGUMENT")
		return
	}
	if rec.Data == nil {
		rec.Data = make(map[string][][]any)
	}
	grid, rows, cols, cells := writeRangeValues(rec.Data[rng.Sheet], rng.StartRow, rng.StartCol, req.Values)
	rec.Data[rng.Sheet] = grid
	if err := t.repo.Put(r.Context(), kindSpreadsheet, id, rec); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	updatedRange := formatA1Range(rng.Sheet, rng.StartRow, rng.StartCol, rng.StartRow+rows-1, rng.StartCol+cols-1)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"spreadsheetId":  id,
		"updatedRange":   updatedRange,
		"updatedRows":    rows,
		"updatedColumns": cols,
		"updatedCells":   cells,
	})
}

func (t *Twin) sheetsAppendValues(w http.ResponseWriter, r *http.Request, id, rawRange string) {
	var req struct {
		Values [][]any `json:"values"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	defaultSheet := rec.Spreadsheet.Sheets[0].Properties.Title
	rng, err := parseA1Range(rawRange, defaultSheet, rec.Spreadsheet.Sheets)
	if err != nil {
		writeGoogleError(w, http.StatusBadRequest, err.Error(), "INVALID_ARGUMENT")
		return
	}
	if rec.Data == nil {
		rec.Data = make(map[string][][]any)
	}
	existing := rec.Data[rng.Sheet]
	appendRow := len(existing)
	// Skip trailing empty rows so append lands right after last populated row.
	for appendRow > rng.StartRow && isRowEmpty(existing[appendRow-1]) {
		appendRow--
	}
	if appendRow < rng.StartRow {
		appendRow = rng.StartRow
	}

	grid, rows, cols, cells := writeRangeValues(existing, appendRow, rng.StartCol, req.Values)
	rec.Data[rng.Sheet] = grid
	if err := t.repo.Put(r.Context(), kindSpreadsheet, id, rec); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	updatedRange := formatA1Range(rng.Sheet, appendRow, rng.StartCol, appendRow+rows-1, rng.StartCol+cols-1)
	tableRange := formatA1Range(rng.Sheet, rng.StartRow, rng.StartCol, appendRow-1, rng.StartCol+cols-1)
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"spreadsheetId": id,
		"tableRange":    tableRange,
		"updates": map[string]any{
			"spreadsheetId":  id,
			"updatedRange":   updatedRange,
			"updatedRows":    rows,
			"updatedColumns": cols,
			"updatedCells":   cells,
		},
	})
}

func (t *Twin) sheetsClearValues(w http.ResponseWriter, r *http.Request, id, rawRange string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	defaultSheet := rec.Spreadsheet.Sheets[0].Properties.Title
	rng, err := parseA1Range(rawRange, defaultSheet, rec.Spreadsheet.Sheets)
	if err != nil {
		writeGoogleError(w, http.StatusBadRequest, err.Error(), "INVALID_ARGUMENT")
		return
	}
	grid := rec.Data[rng.Sheet]
	if len(grid) > 0 {
		endRow := rng.EndRow
		if endRow < 0 || endRow >= len(grid) {
			endRow = len(grid) - 1
		}
		for rIdx := rng.StartRow; rIdx <= endRow; rIdx++ {
			if rIdx >= len(grid) {
				break
			}
			endCol := rng.EndCol
			if endCol < 0 || endCol >= len(grid[rIdx]) {
				endCol = len(grid[rIdx]) - 1
			}
			for cIdx := rng.StartCol; cIdx <= endCol; cIdx++ {
				if cIdx < len(grid[rIdx]) {
					grid[rIdx][cIdx] = ""
				}
			}
		}
		for len(grid) > 0 && isRowEmpty(grid[len(grid)-1]) {
			grid = grid[:len(grid)-1]
		}
		rec.Data[rng.Sheet] = grid
		if err := t.repo.Put(r.Context(), kindSpreadsheet, id, rec); err != nil {
			writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
			return
		}
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"spreadsheetId": id,
		"clearedRange":  rawRange,
	})
}

func (t *Twin) sheetsBatchGetValues(w http.ResponseWriter, r *http.Request, id string) {
	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	ranges := r.URL.Query()["ranges"]
	if len(ranges) == 0 && r.Method == http.MethodPost {
		var body struct {
			Ranges []string `json:"ranges"`
		}
		if err := saasutil.DecodeJSON(r, &body); err == nil {
			ranges = body.Ranges
		}
	}

	defaultSheet := rec.Spreadsheet.Sheets[0].Properties.Title
	valueRanges := make([]map[string]any, 0, len(ranges))
	for _, rawRange := range ranges {
		rng, err := parseA1Range(rawRange, defaultSheet, rec.Spreadsheet.Sheets)
		if err != nil {
			writeGoogleError(w, http.StatusBadRequest, err.Error(), "INVALID_ARGUMENT")
			return
		}
		vals := readRangeValues(rec.Data[rng.Sheet], rng)
		valueRanges = append(valueRanges, map[string]any{
			"range":          rawRange,
			"majorDimension": "ROWS",
			"values":         vals,
		})
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"spreadsheetId": id,
		"valueRanges":   valueRanges,
	})
}

func (t *Twin) sheetsBatchUpdate(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Requests []struct {
			AddSheet *struct {
				Properties SheetProperties `json:"properties"`
			} `json:"addSheet"`
			DeleteSheet *struct {
				SheetID int `json:"sheetId"`
			} `json:"deleteSheet"`
			UpdateSpreadsheetProperties *struct {
				Properties SpreadsheetProperties `json:"properties"`
			} `json:"updateSpreadsheetProperties"`
		} `json:"requests"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var rec spreadsheetRecord
	if err := t.repo.Get(r.Context(), kindSpreadsheet, id, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested spreadsheet was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	if rec.Data == nil {
		rec.Data = make(map[string][][]any)
	}

	replies := make([]map[string]any, 0, len(req.Requests))
	for _, op := range req.Requests {
		switch {
		case op.AddSheet != nil:
			props := op.AddSheet.Properties
			if strings.TrimSpace(props.Title) == "" {
				props.Title = fmt.Sprintf("Sheet%d", len(rec.Spreadsheet.Sheets)+1)
			}
			for _, s := range rec.Spreadsheet.Sheets {
				if strings.EqualFold(s.Properties.Title, props.Title) {
					writeGoogleError(w, http.StatusBadRequest, fmt.Sprintf("A sheet with the name %q already exists.", props.Title), "INVALID_ARGUMENT")
					return
				}
			}
			if props.SheetID == 0 {
				if rec.NextSheetID == 0 {
					rec.NextSheetID = len(rec.Spreadsheet.Sheets) + 1
				}
				props.SheetID = rec.NextSheetID
				rec.NextSheetID++
			}
			props.Index = len(rec.Spreadsheet.Sheets)
			if props.SheetType == "" {
				props.SheetType = "GRID"
			}
			if props.GridProperties.RowCount == 0 {
				props.GridProperties.RowCount = 1000
			}
			if props.GridProperties.ColumnCount == 0 {
				props.GridProperties.ColumnCount = 26
			}
			rec.Spreadsheet.Sheets = append(rec.Spreadsheet.Sheets, Sheet{Properties: props})
			rec.Data[props.Title] = [][]any{}
			replies = append(replies, map[string]any{
				"addSheet": map[string]any{"properties": props},
			})

		case op.DeleteSheet != nil:
			if len(rec.Spreadsheet.Sheets) <= 1 {
				writeGoogleError(w, http.StatusBadRequest, "Cannot delete the last remaining sheet.", "INVALID_ARGUMENT")
				return
			}
			foundIdx := -1
			for i, s := range rec.Spreadsheet.Sheets {
				if s.Properties.SheetID == op.DeleteSheet.SheetID {
					foundIdx = i
					break
				}
			}
			if foundIdx < 0 {
				writeGoogleError(w, http.StatusBadRequest, fmt.Sprintf("No sheet with id %d.", op.DeleteSheet.SheetID), "INVALID_ARGUMENT")
				return
			}
			removedTitle := rec.Spreadsheet.Sheets[foundIdx].Properties.Title
			rec.Spreadsheet.Sheets = append(rec.Spreadsheet.Sheets[:foundIdx], rec.Spreadsheet.Sheets[foundIdx+1:]...)
			for i := range rec.Spreadsheet.Sheets {
				rec.Spreadsheet.Sheets[i].Properties.Index = i
			}
			delete(rec.Data, removedTitle)
			replies = append(replies, map[string]any{})

		case op.UpdateSpreadsheetProperties != nil:
			if op.UpdateSpreadsheetProperties.Properties.Title != "" {
				rec.Spreadsheet.Properties.Title = op.UpdateSpreadsheetProperties.Properties.Title
				t.registerDriveFileLocked(r.Context(), id, rec.Spreadsheet.Properties.Title, mimeSpreadsheet, nil, nil)
			}
			replies = append(replies, map[string]any{})
		default:
			replies = append(replies, map[string]any{})
		}
	}

	if err := t.repo.Put(r.Context(), kindSpreadsheet, id, rec); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"spreadsheetId": id,
		"replies":       replies,
	})
}

// ==================== Google Docs ====================

// DocTextRun represents a run of styled text inside a Google Docs paragraph.
type DocTextRun struct {
	Content string `json:"content"`
}

// DocParagraphElement represents a single element inside a paragraph.
type DocParagraphElement struct {
	StartIndex int         `json:"startIndex"`
	EndIndex   int         `json:"endIndex"`
	TextRun    *DocTextRun `json:"textRun,omitempty"`
}

// DocParagraph represents a paragraph in a Google Doc.
type DocParagraph struct {
	Elements []DocParagraphElement `json:"elements"`
}

// DocStructuralElement represents a top-level body element in a Google Doc.
type DocStructuralElement struct {
	StartIndex int           `json:"startIndex"`
	EndIndex   int           `json:"endIndex"`
	Paragraph  *DocParagraph `json:"paragraph,omitempty"`
}

// DocBody represents the body of a Google Doc.
type DocBody struct {
	Content []DocStructuralElement `json:"content"`
}

// Document represents a Google Docs v1 document resource.
type Document struct {
	DocumentID string  `json:"documentId"`
	Title      string  `json:"title"`
	RevisionID string  `json:"revisionId"`
	Body       DocBody `json:"body"`
}

type documentRecord struct {
	DocumentID string `json:"documentId"`
	Title      string `json:"title"`
	RevisionID string `json:"revisionId"`
	PlainText  string `json:"plainText"`
}

func (d documentRecord) toDocument() Document {
	text := d.PlainText
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	lines := strings.Split(text, "\n")
	// Trailing split after final "\n" produces an empty string.
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	elements := make([]DocStructuralElement, 0, len(lines))
	cursor := 1
	for _, line := range lines {
		content := line + "\n"
		end := cursor + len([]rune(content))
		elements = append(elements, DocStructuralElement{
			StartIndex: cursor,
			EndIndex:   end,
			Paragraph: &DocParagraph{
				Elements: []DocParagraphElement{
					{
						StartIndex: cursor,
						EndIndex:   end,
						TextRun:    &DocTextRun{Content: content},
					},
				},
			},
		})
		cursor = end
	}
	return Document{
		DocumentID: d.DocumentID,
		Title:      d.Title,
		RevisionID: d.RevisionID,
		Body:       DocBody{Content: elements},
	}
}

func (t *Twin) handleDocs(w http.ResponseWriter, r *http.Request, path string) {
	allowAPIKey := r.Method == http.MethodGet || r.Method == http.MethodHead
	if _, ok := t.authenticate(w, r, allowAPIKey); !ok {
		return
	}

	const prefix = "/v1/documents"
	if !strings.HasPrefix(path, prefix) {
		writeGoogleError(w, http.StatusNotFound, "Docs endpoint not found.", "NOT_FOUND")
		return
	}
	sub := strings.TrimSuffix(strings.TrimPrefix(path, prefix), "/")
	if sub == "" {
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.docsCreate(w, r)
		return
	}

	rest := strings.TrimPrefix(sub, "/")
	if strings.HasSuffix(rest, ":batchUpdate") {
		if r.Method != http.MethodPost {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		docID := unescapeSegment(strings.TrimSuffix(rest, ":batchUpdate"))
		t.docsBatchUpdate(w, r, docID)
		return
	}

	if !strings.Contains(rest, "/") {
		docID := unescapeSegment(rest)
		if r.Method != http.MethodGet {
			writeGoogleError(w, http.StatusMethodNotAllowed, "Method not allowed.", "UNIMPLEMENTED")
			return
		}
		t.docsGet(w, r, docID)
		return
	}

	writeGoogleError(w, http.StatusNotFound, "Docs endpoint not found.", "NOT_FOUND")
}

func (t *Twin) createDocumentLocked(ctx context.Context, id, title, initialText string) (documentRecord, error) {
	if id == "" {
		id = saasutil.RandomID("doc_", 8)
	}
	if strings.TrimSpace(title) == "" {
		title = "Untitled document"
	}
	rec := documentRecord{
		DocumentID: id,
		Title:      title,
		RevisionID: "rev-1",
		PlainText:  initialText,
	}
	if err := t.repo.Put(ctx, kindDocument, id, rec); err != nil {
		return rec, err
	}
	// Sync document metadata to Google Drive!
	t.registerDriveFileLocked(ctx, id, title, mimeDocument, nil, []byte(initialText))
	return rec, nil
}

func (t *Twin) docsCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DocumentID string `json:"documentId"`
		Title      string `json:"title"`
		Content    string `json:"content"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	rec, err := t.createDocumentLocked(r.Context(), req.DocumentID, req.Title, req.Content)
	t.mu.Unlock()
	if err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, rec.toDocument())
}

func (t *Twin) docsGet(w http.ResponseWriter, r *http.Request, docID string) {
	var rec documentRecord
	if err := t.repo.Get(r.Context(), kindDocument, docID, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested document was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, rec.toDocument())
}

func (t *Twin) docsBatchUpdate(w http.ResponseWriter, r *http.Request, docID string) {
	var req struct {
		Requests []struct {
			InsertText *struct {
				Text                 string `json:"text"`
				Location             *struct{ Index int `json:"index"` } `json:"location"`
				EndOfSegmentLocation *struct{ SegmentID string `json:"segmentId"` } `json:"endOfSegmentLocation"`
			} `json:"insertText"`
			ReplaceAllText *struct {
				ContainsText struct {
					Text      string `json:"text"`
					MatchCase *bool  `json:"matchCase"`
				} `json:"containsText"`
				ReplaceText string `json:"replaceText"`
			} `json:"replaceAllText"`
			DeleteContentRange *struct {
				Range struct {
					StartIndex int `json:"startIndex"`
					EndIndex   int `json:"endIndex"`
				} `json:"range"`
			} `json:"deleteContentRange"`
		} `json:"requests"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGoogleError(w, http.StatusBadRequest, "Invalid JSON payload.", "INVALID_ARGUMENT")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	var rec documentRecord
	if err := t.repo.Get(r.Context(), kindDocument, docID, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeGoogleError(w, http.StatusNotFound, "Requested document was not found.", "NOT_FOUND")
			return
		}
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}

	replies := make([]map[string]any, 0, len(req.Requests))
	for _, op := range req.Requests {
		switch {
		case op.InsertText != nil:
			runes := []rune(rec.PlainText)
			insertAt := len(runes)
			if op.InsertText.EndOfSegmentLocation == nil && op.InsertText.Location != nil {
				// Google Docs body indices are 1-based.
				idx := op.InsertText.Location.Index - 1
				if idx < 0 {
					idx = 0
				}
				if idx > len(runes) {
					idx = len(runes)
				}
				insertAt = idx
			}
			rec.PlainText = string(runes[:insertAt]) + op.InsertText.Text + string(runes[insertAt:])
			replies = append(replies, map[string]any{})

		case op.ReplaceAllText != nil:
			needle := op.ReplaceAllText.ContainsText.Text
			repl := op.ReplaceAllText.ReplaceText
			matchCase := true
			if op.ReplaceAllText.ContainsText.MatchCase != nil {
				matchCase = *op.ReplaceAllText.ContainsText.MatchCase
			}
			count := 0
			if needle != "" {
				if matchCase {
					count = strings.Count(rec.PlainText, needle)
					rec.PlainText = strings.ReplaceAll(rec.PlainText, needle, repl)
				} else {
					re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(needle))
					count = len(re.FindAllStringIndex(rec.PlainText, -1))
					rec.PlainText = re.ReplaceAllString(rec.PlainText, repl)
				}
			}
			replies = append(replies, map[string]any{
				"replaceAllText": map[string]any{
					"occurrencesChanged": count,
				},
			})

		case op.DeleteContentRange != nil:
			runes := []rune(rec.PlainText)
			start := op.DeleteContentRange.Range.StartIndex - 1
			end := op.DeleteContentRange.Range.EndIndex - 1
			if start < 0 {
				start = 0
			}
			if end > len(runes) {
				end = len(runes)
			}
			if start < end {
				rec.PlainText = string(runes[:start]) + string(runes[end:])
			}
			replies = append(replies, map[string]any{})

		default:
			replies = append(replies, map[string]any{})
		}
	}

	revNum := 1
	if strings.HasPrefix(rec.RevisionID, "rev-") {
		if n, err := strconv.Atoi(strings.TrimPrefix(rec.RevisionID, "rev-")); err == nil {
			revNum = n
		}
	}
	rec.RevisionID = fmt.Sprintf("rev-%d", revNum+1)

	if err := t.repo.Put(r.Context(), kindDocument, docID, rec); err != nil {
		writeGoogleError(w, http.StatusInternalServerError, err.Error(), "INTERNAL")
		return
	}
	t.registerDriveFileLocked(r.Context(), docID, rec.Title, mimeDocument, nil, []byte(rec.PlainText))

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"documentId": docID,
		"replies":    replies,
		"writeControl": map[string]string{
			"requiredRevisionId": rec.RevisionID,
		},
	})
}

// ==================== Seeding ====================

func (t *Twin) seedDriveDocsSheets(ctx context.Context, data map[string]any) error {
	sources := []map[string]any{data}
	for _, nestedKey := range []string{"drive", "sheets", "docs"} {
		if nested, ok := data[nestedKey].(map[string]any); ok {
			sources = append(sources, nested)
		}
	}
	for _, src := range sources {
		files, err := decodeSeedList[driveFileInput](src, "drive_files", "files")
		if err != nil {
			return fmt.Errorf("decode drive_files: %w", err)
		}
		for _, f := range files {
			id := f.ID
			if id == "" {
				id = saasutil.RandomID("file_", 8)
			}
			name := f.Name
			if name == "" {
				name = "Untitled"
			}
			mt := f.MimeType
			if mt == "" {
				mt = "application/octet-stream"
			}
			var content []byte
			if f.Content != "" {
				content = []byte(f.Content)
			}
			t.registerDriveFileLocked(ctx, id, name, mt, f.Parents, content)
			if f.Description != "" || (f.Trashed != nil && *f.Trashed) {
				var rec driveFileRecord
				if err := t.repo.Get(ctx, kindDriveFile, id, &rec); err == nil {
					rec.File.Description = f.Description
					if f.Trashed != nil {
						rec.File.Trashed = *f.Trashed
					}
					_ = t.repo.Put(ctx, kindDriveFile, id, rec)
				}
			}
		}

		sheetsList, err := decodeSeedList[struct {
			ID     string             `json:"id"`
			Title  string             `json:"title"`
			Sheets []Sheet            `json:"sheets"`
			Values map[string][][]any `json:"values"`
		}](src, "spreadsheets")
		if err != nil {
			return fmt.Errorf("decode spreadsheets: %w", err)
		}
		for _, ss := range sheetsList {
			if _, err := t.createSpreadsheetLocked(ctx, ss.ID, ss.Title, ss.Sheets, ss.Values); err != nil {
				return err
			}
		}

		docsList, err := decodeSeedList[struct {
			ID      string `json:"id"`
			Title   string `json:"title"`
			Content string `json:"content"`
			Text    string `json:"text"`
		}](src, "documents")
		if err != nil {
			return fmt.Errorf("decode documents: %w", err)
		}
		for _, d := range docsList {
			txt := d.Content
			if txt == "" {
				txt = d.Text
			}
			if _, err := t.createDocumentLocked(ctx, d.ID, d.Title, txt); err != nil {
				return err
			}
		}
	}
	return nil
}
