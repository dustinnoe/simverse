package microsoft365

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// --- OneDrive Models ---

// DriveFileFacet describes file metadata on a DriveItem.
type DriveFileFacet struct {
	MimeType string `json:"mimeType,omitempty" yaml:"mimeType,omitempty"`
}

// DriveFolderFacet describes folder metadata on a DriveItem.
type DriveFolderFacet struct {
	ChildCount int `json:"childCount" yaml:"childCount"`
}

// ItemReference identifies the parent location of a DriveItem.
type ItemReference struct {
	Path string `json:"path,omitempty" yaml:"path,omitempty"`
}

// DriveItem represents a OneDrive file or folder.
type DriveItem struct {
	ID                   string            `json:"id" yaml:"id"`
	OwnerID              string            `json:"ownerId,omitempty" yaml:"ownerId,omitempty"`
	Name                 string            `json:"name" yaml:"name"`
	Path                 string            `json:"path,omitempty" yaml:"path,omitempty"`
	Size                 int64             `json:"size" yaml:"size"`
	WebURL               string            `json:"webUrl,omitempty" yaml:"webUrl,omitempty"`
	File                 *DriveFileFacet   `json:"file,omitempty" yaml:"file,omitempty"`
	Folder               *DriveFolderFacet `json:"folder,omitempty" yaml:"folder,omitempty"`
	ParentReference      *ItemReference    `json:"parentReference,omitempty" yaml:"parentReference,omitempty"`
	CreatedDateTime      string            `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastModifiedDateTime string            `json:"lastModifiedDateTime,omitempty" yaml:"lastModifiedDateTime,omitempty"`
}

type seedDriveItem struct {
	DriveItem
	Content       string `json:"content,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
}

type driveContentRecord struct {
	ItemID        string `json:"item_id"`
	ContentType   string `json:"content_type"`
	ContentBase64 string `json:"content_base64"`
}

// --- SharePoint Models ---

// Site represents a SharePoint site.
type Site struct {
	ID                   string `json:"id" yaml:"id"`
	Name                 string `json:"name,omitempty" yaml:"name,omitempty"`
	DisplayName          string `json:"displayName" yaml:"displayName"`
	Description          string `json:"description,omitempty" yaml:"description,omitempty"`
	WebURL               string `json:"webUrl,omitempty" yaml:"webUrl,omitempty"`
	CreatedDateTime      string `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastModifiedDateTime string `json:"lastModifiedDateTime,omitempty" yaml:"lastModifiedDateTime,omitempty"`
}

// ListInfo carries SharePoint list template details.
type ListInfo struct {
	Template string `json:"template,omitempty" yaml:"template,omitempty"`
}

// SiteList represents a SharePoint list within a site.
type SiteList struct {
	ID                   string    `json:"id" yaml:"id"`
	SiteID               string    `json:"siteId,omitempty" yaml:"siteId,omitempty"`
	DisplayName          string    `json:"displayName" yaml:"displayName"`
	Description          string    `json:"description,omitempty" yaml:"description,omitempty"`
	WebURL               string    `json:"webUrl,omitempty" yaml:"webUrl,omitempty"`
	List                 *ListInfo `json:"list,omitempty" yaml:"list,omitempty"`
	CreatedDateTime      string    `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastModifiedDateTime string    `json:"lastModifiedDateTime,omitempty" yaml:"lastModifiedDateTime,omitempty"`
}

// SiteListItem represents a row/item inside a SharePoint list.
type SiteListItem struct {
	ID                   string         `json:"id" yaml:"id"`
	SiteID               string         `json:"siteId,omitempty" yaml:"siteId,omitempty"`
	ListID               string         `json:"listId,omitempty" yaml:"listId,omitempty"`
	Fields               map[string]any `json:"fields" yaml:"fields"`
	CreatedDateTime      string         `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastModifiedDateTime string         `json:"lastModifiedDateTime,omitempty" yaml:"lastModifiedDateTime,omitempty"`
}

// --- Microsoft Teams Models ---

// Team represents a Microsoft Teams team.
type Team struct {
	ID              string `json:"id" yaml:"id"`
	DisplayName     string `json:"displayName" yaml:"displayName"`
	Description     string `json:"description,omitempty" yaml:"description,omitempty"`
	Visibility      string `json:"visibility,omitempty" yaml:"visibility,omitempty"`
	IsArchived      bool   `json:"isArchived" yaml:"isArchived"`
	CreatedDateTime string `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
}

// TeamChannel represents a channel inside a Microsoft Team.
type TeamChannel struct {
	ID              string `json:"id" yaml:"id"`
	TeamID          string `json:"teamId,omitempty" yaml:"teamId,omitempty"`
	DisplayName     string `json:"displayName" yaml:"displayName"`
	Description     string `json:"description,omitempty" yaml:"description,omitempty"`
	MembershipType  string `json:"membershipType,omitempty" yaml:"membershipType,omitempty"`
	CreatedDateTime string `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
}

// ChatMember represents a participant in a Microsoft Teams chat.
type ChatMember struct {
	ID          string   `json:"id,omitempty" yaml:"id,omitempty"`
	DisplayName string   `json:"displayName,omitempty" yaml:"displayName,omitempty"`
	UserID      string   `json:"userId,omitempty" yaml:"userId,omitempty"`
	Email       string   `json:"email,omitempty" yaml:"email,omitempty"`
	Roles       []string `json:"roles,omitempty" yaml:"roles,omitempty"`
}

// Chat represents a 1:1 or group chat in Microsoft Teams.
type Chat struct {
	ID                  string       `json:"id" yaml:"id"`
	Topic               string       `json:"topic,omitempty" yaml:"topic,omitempty"`
	ChatType            string       `json:"chatType" yaml:"chatType"`
	Members             []ChatMember `json:"members,omitempty" yaml:"members,omitempty"`
	CreatedDateTime     string       `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastUpdatedDateTime string       `json:"lastUpdatedDateTime,omitempty" yaml:"lastUpdatedDateTime,omitempty"`
}

// IdentitySet identifies the sender of a Teams message.
type IdentitySet struct {
	User *Identity `json:"user,omitempty" yaml:"user,omitempty"`
}

// Identity identifies a Graph user principal in Teams messages.
type Identity struct {
	ID          string `json:"id,omitempty" yaml:"id,omitempty"`
	DisplayName string `json:"displayName,omitempty" yaml:"displayName,omitempty"`
}

// ChatMessage represents a message in a Teams channel or chat.
type ChatMessage struct {
	ID              string       `json:"id" yaml:"id"`
	TeamID          string       `json:"teamId,omitempty" yaml:"teamId,omitempty"`
	ChannelID       string       `json:"channelId,omitempty" yaml:"channelId,omitempty"`
	ChatID          string       `json:"chatId,omitempty" yaml:"chatId,omitempty"`
	MessageType     string       `json:"messageType,omitempty" yaml:"messageType,omitempty"`
	Subject         string       `json:"subject,omitempty" yaml:"subject,omitempty"`
	Body            ItemBody     `json:"body" yaml:"body"`
	From            *IdentitySet `json:"from,omitempty" yaml:"from,omitempty"`
	CreatedDateTime string       `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
}

// --- Subscriptions & Security Models ---

// Subscription represents a Microsoft Graph change-notification subscription.
type Subscription struct {
	ID                 string `json:"id" yaml:"id"`
	Resource           string `json:"resource" yaml:"resource"`
	ChangeType         string `json:"changeType" yaml:"changeType"`
	NotificationURL    string `json:"notificationUrl" yaml:"notificationUrl"`
	ExpirationDateTime string `json:"expirationDateTime" yaml:"expirationDateTime"`
	ClientState        string `json:"clientState,omitempty" yaml:"clientState,omitempty"`
	ApplicationID      string `json:"applicationId,omitempty" yaml:"applicationId,omitempty"`
	CreatorID          string `json:"creatorId,omitempty" yaml:"creatorId,omitempty"`
}

// AlertComment represents an analyst note attached to a security alert.
type AlertComment struct {
	Comment         string `json:"comment" yaml:"comment"`
	CreatedBy       string `json:"createdBy,omitempty" yaml:"createdBy,omitempty"`
	CreatedDateTime string `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
}

// SecurityAlert represents a Microsoft Graph Security API alerts_v2 resource.
type SecurityAlert struct {
	ID                 string           `json:"id" yaml:"id"`
	Title              string           `json:"title" yaml:"title"`
	Description        string           `json:"description,omitempty" yaml:"description,omitempty"`
	Severity           string           `json:"severity" yaml:"severity"`
	Status             string           `json:"status" yaml:"status"`
	Classification     string           `json:"classification,omitempty" yaml:"classification,omitempty"`
	Determination      string           `json:"determination,omitempty" yaml:"determination,omitempty"`
	Category           string           `json:"category,omitempty" yaml:"category,omitempty"`
	AssignedTo         string           `json:"assignedTo,omitempty" yaml:"assignedTo,omitempty"`
	ServiceSource      string           `json:"serviceSource,omitempty" yaml:"serviceSource,omitempty"`
	DetectionSource    string           `json:"detectionSource,omitempty" yaml:"detectionSource,omitempty"`
	RecommendedActions string           `json:"recommendedActions,omitempty" yaml:"recommendedActions,omitempty"`
	Comments           []AlertComment   `json:"comments,omitempty" yaml:"comments,omitempty"`
	Evidence           []map[string]any `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	CreatedDateTime    string           `json:"createdDateTime,omitempty" yaml:"createdDateTime,omitempty"`
	LastUpdateDateTime string           `json:"lastUpdateDateTime,omitempty" yaml:"lastUpdateDateTime,omitempty"`
	ResolvedDateTime   string           `json:"resolvedDateTime,omitempty" yaml:"resolvedDateTime,omitempty"`
}

// --- OneDrive Routing & Handlers ---

func normalizeDrivePath(p string) string {
	p = strings.TrimSpace(p)
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.Trim(p, "/")
	if p == "" || p == "." {
		return ""
	}
	return path.Clean(p)
}

func driveParentRef(itemPath string) *ItemReference {
	dir := path.Dir(itemPath)
	if dir == "." || dir == "/" || dir == "" {
		return &ItemReference{Path: "/drive/root:"}
	}
	return &ItemReference{Path: "/drive/root:/" + dir}
}

func (t *Twin) listOwnerDriveItems(ctx context.Context, ownerID string) ([]DriveItem, error) {
	recs, err := t.repo.List(ctx, kindDriveItem)
	if err != nil {
		return nil, err
	}
	out := make([]DriveItem, 0)
	for _, rec := range recs {
		var di DriveItem
		if err := json.Unmarshal(rec.Payload, &di); err == nil && di.OwnerID == ownerID {
			out = append(out, di)
		}
	}
	return out, nil
}

func (t *Twin) findDriveItemByPath(ctx context.Context, ownerID, itemPath string) (DriveItem, bool) {
	norm := normalizeDrivePath(itemPath)
	items, err := t.listOwnerDriveItems(ctx, ownerID)
	if err != nil {
		return DriveItem{}, false
	}
	for _, di := range items {
		if strings.EqualFold(normalizeDrivePath(di.Path), norm) {
			return di, true
		}
	}
	return DriveItem{}, false
}

func (t *Twin) routeDrive(w http.ResponseWriter, r *http.Request, apiVersion, ownerID, sub string) {
	sub = strings.TrimPrefix(sub, "/")
	ctx := r.Context()

	// GET /drive/root/children
	if sub == "root/children" {
		if r.Method != http.MethodGet {
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
			return
		}
		items, err := t.listOwnerDriveItems(ctx, ownerID)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/drive/root/children", ownerID)), items)
		return
	}

	// Path-addressed content: PUT/GET /drive/root:/{path}:/content (or metadata GET /drive/root:/{path})
	if strings.HasPrefix(sub, "root:/") {
		rest := strings.TrimPrefix(sub, "root:/")
		if strings.HasSuffix(rest, ":/content") {
			filePath := normalizeDrivePath(strings.TrimSuffix(rest, ":/content"))
			if filePath == "" {
				writeGraphError(w, http.StatusBadRequest, "invalidRequest", "File path is required.")
				return
			}
			switch r.Method {
			case http.MethodPut:
				t.handleDriveUpload(w, r, apiVersion, ownerID, filePath)
			case http.MethodGet:
				t.handleDriveDownloadByPath(w, r, ownerID, filePath)
			default:
				writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
			}
			return
		}
		// Metadata lookup by path: GET /drive/root:/{path}
		filePath := normalizeDrivePath(strings.TrimSuffix(rest, ":"))
		if r.Method == http.MethodGet {
			di, ok := t.findDriveItemByPath(ctx, ownerID, filePath)
			if !ok {
				writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Drive item '%s' not found.", filePath))
				return
			}
			writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/drive/items/$entity", ownerID)), di)
			return
		}
	}

	// /drive/items/{itemId}[/content|/createLink]
	parts := splitPath(sub)
	if len(parts) >= 2 && parts[0] == "items" {
		itemID := parts[1]
		if len(parts) == 2 {
			t.handleDriveItemByID(w, r, apiVersion, ownerID, itemID)
			return
		}
		if len(parts) == 3 && parts[2] == "createLink" {
			t.handleDriveCreateLink(w, r, apiVersion, ownerID, itemID)
			return
		}
		if len(parts) == 3 && parts[2] == "content" && r.Method == http.MethodGet {
			t.handleDriveDownloadByID(w, r, ownerID, itemID)
			return
		}
	}

	writeGraphError(w, http.StatusNotFound, "itemNotFound", "Unknown OneDrive endpoint.")
}

func (t *Twin) handleDriveUpload(w http.ResponseWriter, r *http.Request, apiVersion, ownerID, filePath string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	data, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "Failed to read request body.")
		return
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		ct = http.DetectContentType(data)
	}

	ctx := r.Context()
	now := store.NowUTC()
	existing, isUpdate := t.findDriveItemByPath(ctx, ownerID, filePath)
	item := DriveItem{
		ID:                   store.NewUUIDv7(),
		OwnerID:              ownerID,
		Name:                 path.Base(filePath),
		Path:                 filePath,
		Size:                 int64(len(data)),
		File:                 &DriveFileFacet{MimeType: ct},
		ParentReference:      driveParentRef(filePath),
		CreatedDateTime:      now,
		LastModifiedDateTime: now,
	}
	status := http.StatusCreated
	changeType := "created"
	if isUpdate {
		item.ID = existing.ID
		item.CreatedDateTime = existing.CreatedDateTime
		status = http.StatusOK
		changeType = "updated"
	}
	item.WebURL = fmt.Sprintf("https://microsoft365.%s/drive/items/%s", t.tld, item.ID)

	if err := t.repo.Put(ctx, kindDriveItem, item.ID, item); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	rec := driveContentRecord{
		ItemID:        item.ID,
		ContentType:   ct,
		ContentBase64: base64.StdEncoding.EncodeToString(data),
	}
	if err := t.repo.Put(ctx, kindDriveContent, item.ID, rec); err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}

	t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/drive/items/%s", ownerID, item.ID), changeType, "#Microsoft.Graph.DriveItem", item.ID)
	writeODataItem(w, r, status, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/drive/items/$entity", ownerID)), item)
}

func (t *Twin) handleDriveDownloadByPath(w http.ResponseWriter, r *http.Request, ownerID, filePath string) {
	ctx := r.Context()
	di, ok := t.findDriveItemByPath(ctx, ownerID, filePath)
	if !ok {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("File '%s' not found.", filePath))
		return
	}
	t.writeDriveContent(w, ctx, di)
}

func (t *Twin) handleDriveDownloadByID(w http.ResponseWriter, r *http.Request, ownerID, itemID string) {
	ctx := r.Context()
	var di DriveItem
	if err := t.repo.Get(ctx, kindDriveItem, itemID, &di); errors.Is(err, store.ErrNotFound) || di.OwnerID != ownerID {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Drive item '%s' not found.", itemID))
		return
	}
	t.writeDriveContent(w, ctx, di)
}

func (t *Twin) writeDriveContent(w http.ResponseWriter, ctx context.Context, di DriveItem) {
	var rec driveContentRecord
	if err := t.repo.Get(ctx, kindDriveContent, di.ID, &rec); errors.Is(err, store.ErrNotFound) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		return
	} else if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	raw, err := base64.StdEncoding.DecodeString(rec.ContentBase64)
	if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", "Corrupt file content.")
		return
	}
	ct := rec.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (t *Twin) handleDriveItemByID(w http.ResponseWriter, r *http.Request, apiVersion, ownerID, itemID string) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		var di DriveItem
		if err := t.repo.Get(ctx, kindDriveItem, itemID, &di); errors.Is(err, store.ErrNotFound) || di.OwnerID != ownerID {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Drive item '%s' not found.", itemID))
			return
		} else if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("users('%s')/drive/items/$entity", ownerID)), di)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		var di DriveItem
		if err := t.repo.Get(ctx, kindDriveItem, itemID, &di); errors.Is(err, store.ErrNotFound) || di.OwnerID != ownerID {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Drive item '%s' not found.", itemID))
			return
		}
		_, _ = t.repo.Delete(ctx, kindDriveItem, itemID)
		_, _ = t.repo.Delete(ctx, kindDriveContent, itemID)
		t.notifySubscriptions(ctx, fmt.Sprintf("users/%s/drive/items/%s", ownerID, itemID), "deleted", "#Microsoft.Graph.DriveItem", itemID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) handleDriveCreateLink(w http.ResponseWriter, r *http.Request, apiVersion, ownerID, itemID string) {
	if r.Method != http.MethodPost {
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}
	ctx := r.Context()
	var di DriveItem
	if err := t.repo.Get(ctx, kindDriveItem, itemID, &di); errors.Is(err, store.ErrNotFound) || di.OwnerID != ownerID {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Drive item '%s' not found.", itemID))
		return
	}
	var req struct {
		Type  string `json:"type"`
		Scope string `json:"scope"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "Invalid JSON body.")
		return
	}
	linkType := strings.ToLower(strings.TrimSpace(req.Type))
	if linkType == "" {
		linkType = "view"
	}
	if linkType != "view" && linkType != "edit" && linkType != "embed" {
		writeGraphError(w, http.StatusBadRequest, "invalidRequest", "type must be 'view', 'edit', or 'embed'.")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "organization"
	}
	roles := []string{"read"}
	if linkType == "edit" {
		roles = []string{"write"}
	}
	permID := store.NewUUIDv7()
	shareToken := saasutil.RandomID("shr_", 10)
	perm := map[string]any{
		"@odata.context": t.odataContext(apiVersion, fmt.Sprintf("users('%s')/drive/items('%s')/permissions/$entity", ownerID, itemID)),
		"id":             permID,
		"roles":          roles,
		"link": map[string]any{
			"type":   linkType,
			"scope":  scope,
			"webUrl": fmt.Sprintf("https://microsoft365.%s/:b:/s/share/%s", t.tld, shareToken),
		},
	}
	saasutil.WriteJSON(w, http.StatusCreated, perm)
}

// --- SharePoint Sites, Lists, and List Items ---

func (t *Twin) routeSites(w http.ResponseWriter, r *http.Request, apiVersion string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindSite)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			search := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("search")))
			sites := make([]Site, 0, len(recs))
			for _, rec := range recs {
				var s Site
				if err := json.Unmarshal(rec.Payload, &s); err == nil {
					if search != "" && search != "*" &&
						!strings.Contains(strings.ToLower(s.DisplayName), search) &&
						!strings.Contains(strings.ToLower(s.Name), search) &&
						!strings.Contains(strings.ToLower(s.Description), search) {
						continue
					}
					sites = append(sites, s)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "sites"), sites)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req Site
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.DisplayName) == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "displayName is required.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			if req.Name == "" {
				req.Name = sanitizeNickname(req.DisplayName)
			}
			if req.WebURL == "" {
				req.WebURL = fmt.Sprintf("https://microsoft365.%s/sites/%s", t.tld, req.Name)
			}
			req.CreatedDateTime = now
			req.LastModifiedDateTime = now
			if err := t.repo.Put(ctx, kindSite, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "sites/$entity"), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	siteID := parts[0]
	var site Site
	if err := t.repo.Get(ctx, kindSite, siteID, &site); errors.Is(err, store.ErrNotFound) {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("Site '%s' not found.", siteID))
		return
	} else if err != nil {
		writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}

	if len(parts) == 1 {
		if r.Method == http.MethodGet {
			writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "sites/$entity"), site)
			return
		}
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		return
	}

	if parts[1] == "lists" {
		t.routeSiteLists(w, r, apiVersion, siteID, parts[2:])
		return
	}

	writeGraphError(w, http.StatusNotFound, "itemNotFound", "Unknown site subresource.")
}

func (t *Twin) routeSiteLists(w http.ResponseWriter, r *http.Request, apiVersion, siteID string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindSiteList)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			lists := make([]SiteList, 0)
			for _, rec := range recs {
				var l SiteList
				if err := json.Unmarshal(rec.Payload, &l); err == nil && l.SiteID == siteID {
					lists = append(lists, l)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists", siteID)), lists)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req SiteList
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.DisplayName) == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "displayName is required.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.SiteID = siteID
			if req.List == nil {
				req.List = &ListInfo{Template: "genericList"}
			}
			if req.WebURL == "" {
				req.WebURL = fmt.Sprintf("https://microsoft365.%s/sites/%s/lists/%s", t.tld, siteID, sanitizeNickname(req.DisplayName))
			}
			req.CreatedDateTime = now
			req.LastModifiedDateTime = now
			if err := t.repo.Put(ctx, kindSiteList, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists/$entity", siteID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	listID := parts[0]
	var sl SiteList
	if err := t.repo.Get(ctx, kindSiteList, listID, &sl); errors.Is(err, store.ErrNotFound) || sl.SiteID != siteID {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("List '%s' not found in site '%s'.", listID, siteID))
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists/$entity", siteID)), sl)
		return
	}

	if len(parts) >= 2 && parts[1] == "items" {
		t.routeSiteListItems(w, r, apiVersion, siteID, listID, parts[2:])
		return
	}

	writeGraphError(w, http.StatusNotFound, "itemNotFound", "Unknown SharePoint list subresource.")
}

func (t *Twin) routeSiteListItems(w http.ResponseWriter, r *http.Request, apiVersion, siteID, listID string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindSiteListItem)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			items := make([]SiteListItem, 0)
			for _, rec := range recs {
				var it SiteListItem
				if err := json.Unmarshal(rec.Payload, &it); err == nil && it.SiteID == siteID && it.ListID == listID {
					items = append(items, it)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists('%s')/items", siteID, listID)), items)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req SiteListItem
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.SiteID = siteID
			req.ListID = listID
			if req.Fields == nil {
				req.Fields = map[string]any{}
			}
			req.CreatedDateTime = now
			req.LastModifiedDateTime = now
			if err := t.repo.Put(ctx, kindSiteListItem, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists('%s')/items/$entity", siteID, listID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	itemID := parts[0]
	isFieldsPatch := len(parts) == 2 && parts[1] == "fields"
	if len(parts) > 1 && !isFieldsPatch {
		writeGraphError(w, http.StatusNotFound, "itemNotFound", "Unknown list item subresource.")
		return
	}

	switch r.Method {
	case http.MethodGet:
		var it SiteListItem
		if err := t.repo.Get(ctx, kindSiteListItem, itemID, &it); errors.Is(err, store.ErrNotFound) || it.SiteID != siteID || it.ListID != listID {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("List item '%s' not found.", itemID))
			return
		}
		if isFieldsPatch {
			writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists('%s')/items('%s')/fields/$entity", siteID, listID, itemID)), it.Fields)
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists('%s')/items/$entity", siteID, listID)), it)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		var it SiteListItem
		if err := t.repo.Get(ctx, kindSiteListItem, itemID, &it); errors.Is(err, store.ErrNotFound) || it.SiteID != siteID || it.ListID != listID {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("List item '%s' not found.", itemID))
			return
		}
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
			return
		}
		if it.Fields == nil {
			it.Fields = map[string]any{}
		}
		if isFieldsPatch {
			for k, v := range patch {
				it.Fields[k] = v
			}
		} else if fields, ok := patch["fields"].(map[string]any); ok {
			for k, v := range fields {
				it.Fields[k] = v
			}
		} else {
			for k, v := range patch {
				it.Fields[k] = v
			}
		}
		it.LastModifiedDateTime = store.NowUTC()
		if err := t.repo.Put(ctx, kindSiteListItem, it.ID, it); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("sites('%s')/lists('%s')/items/$entity", siteID, listID)), it)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		var it SiteListItem
		if err := t.repo.Get(ctx, kindSiteListItem, itemID, &it); errors.Is(err, store.ErrNotFound) || it.SiteID != siteID || it.ListID != listID {
			writeGraphError(w, http.StatusNotFound, "itemNotFound", fmt.Sprintf("List item '%s' not found.", itemID))
			return
		}
		_, _ = t.repo.Delete(ctx, kindSiteListItem, itemID)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

// --- Microsoft Teams: Teams, Channels, Chats, Messages ---

func (t *Twin) callerIdentity(ctx context.Context, cred saasutil.Credential) *IdentitySet {
	uid := t.resolveCallerUserID(ctx, cred)
	name := DefaultUserName
	if u, ok := t.findUser(ctx, uid); ok && u.DisplayName != "" {
		name = u.DisplayName
	}
	return &IdentitySet{User: &Identity{ID: uid, DisplayName: name}}
}

func (t *Twin) routeTeams(w http.ResponseWriter, r *http.Request, apiVersion string, parts []string, cred saasutil.Credential) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindTeam)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			teams := make([]Team, 0, len(recs))
			for _, rec := range recs {
				var tm Team
				if err := json.Unmarshal(rec.Payload, &tm); err == nil {
					teams = append(teams, tm)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "teams"), teams)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req Team
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.DisplayName) == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "displayName is required.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			if req.Visibility == "" {
				req.Visibility = "private"
			}
			req.CreatedDateTime = now
			if err := t.repo.Put(ctx, kindTeam, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			// Auto-create default General channel.
			general := TeamChannel{
				ID:              store.NewUUIDv7(),
				TeamID:          req.ID,
				DisplayName:     "General",
				Description:     "Default team channel",
				MembershipType:  "standard",
				CreatedDateTime: now,
			}
			_ = t.repo.Put(ctx, kindChannel, general.ID, general)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "teams/$entity"), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	teamID := parts[0]
	var tm Team
	if err := t.repo.Get(ctx, kindTeam, teamID, &tm); errors.Is(err, store.ErrNotFound) {
		writeGraphError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("Team '%s' not found.", teamID))
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "teams/$entity"), tm)
		return
	}

	if parts[1] == "channels" {
		t.routeTeamChannels(w, r, apiVersion, teamID, parts[2:], cred)
		return
	}

	writeGraphError(w, http.StatusNotFound, "NotFound", "Unknown team subresource.")
}

func (t *Twin) routeTeamChannels(w http.ResponseWriter, r *http.Request, apiVersion, teamID string, parts []string, cred saasutil.Credential) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindChannel)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			channels := make([]TeamChannel, 0)
			for _, rec := range recs {
				var ch TeamChannel
				if err := json.Unmarshal(rec.Payload, &ch); err == nil && ch.TeamID == teamID {
					channels = append(channels, ch)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("teams('%s')/channels", teamID)), channels)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req TeamChannel
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.DisplayName) == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "displayName is required.")
				return
			}
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.TeamID = teamID
			if req.MembershipType == "" {
				req.MembershipType = "standard"
			}
			req.CreatedDateTime = store.NowUTC()
			if err := t.repo.Put(ctx, kindChannel, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("teams('%s')/channels/$entity", teamID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	channelID := parts[0]
	var ch TeamChannel
	if err := t.repo.Get(ctx, kindChannel, channelID, &ch); errors.Is(err, store.ErrNotFound) || ch.TeamID != teamID {
		writeGraphError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("Channel '%s' not found in team '%s'.", channelID, teamID))
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, fmt.Sprintf("teams('%s')/channels/$entity", teamID)), ch)
		return
	}

	if len(parts) == 2 && parts[1] == "messages" {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindChannelMsg)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			msgs := make([]ChatMessage, 0)
			for _, rec := range recs {
				var m ChatMessage
				if err := json.Unmarshal(rec.Payload, &m); err == nil && m.TeamID == teamID && m.ChannelID == channelID {
					msgs = append(msgs, m)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("teams('%s')/channels('%s')/messages", teamID, channelID)), msgs)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req ChatMessage
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.Body.Content) == "" {
				writeGraphError(w, http.StatusBadRequest, "BadRequest", "body.content is required.")
				return
			}
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.TeamID = teamID
			req.ChannelID = channelID
			if req.MessageType == "" {
				req.MessageType = "message"
			}
			if req.Body.ContentType == "" {
				req.Body.ContentType = "text"
			}
			if req.From == nil {
				req.From = t.callerIdentity(ctx, cred)
			}
			req.CreatedDateTime = store.NowUTC()
			if err := t.repo.Put(ctx, kindChannelMsg, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			t.notifySubscriptions(ctx, fmt.Sprintf("teams/%s/channels/%s/messages/%s", teamID, channelID, req.ID), "created", "#Microsoft.Graph.ChatMessage", req.ID)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("teams('%s')/channels('%s')/messages/$entity", teamID, channelID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	writeGraphError(w, http.StatusNotFound, "NotFound", "Unknown channel subresource.")
}

func (t *Twin) routeChats(w http.ResponseWriter, r *http.Request, apiVersion string, parts []string, cred saasutil.Credential) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindChat)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			chats := make([]Chat, 0, len(recs))
			for _, rec := range recs {
				var c Chat
				if err := json.Unmarshal(rec.Payload, &c); err == nil {
					chats = append(chats, c)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "chats"), chats)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req Chat
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "BadRequest", "Invalid JSON body.")
				return
			}
			if req.ChatType == "" {
				req.ChatType = "group"
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.CreatedDateTime = now
			req.LastUpdatedDateTime = now
			if err := t.repo.Put(ctx, kindChat, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "chats/$entity"), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	chatID := parts[0]
	var c Chat
	if err := t.repo.Get(ctx, kindChat, chatID, &c); errors.Is(err, store.ErrNotFound) {
		writeGraphError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("Chat '%s' not found.", chatID))
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "chats/$entity"), c)
		return
	}

	if len(parts) == 2 && parts[1] == "messages" {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindChatMsg)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			msgs := make([]ChatMessage, 0)
			for _, rec := range recs {
				var m ChatMessage
				if err := json.Unmarshal(rec.Payload, &m); err == nil && m.ChatID == chatID {
					msgs = append(msgs, m)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, fmt.Sprintf("chats('%s')/messages", chatID)), msgs)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req ChatMessage
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.Body.Content) == "" {
				writeGraphError(w, http.StatusBadRequest, "BadRequest", "body.content is required.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			req.ChatID = chatID
			if req.MessageType == "" {
				req.MessageType = "message"
			}
			if req.Body.ContentType == "" {
				req.Body.ContentType = "text"
			}
			if req.From == nil {
				req.From = t.callerIdentity(ctx, cred)
			}
			req.CreatedDateTime = now
			if err := t.repo.Put(ctx, kindChatMsg, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			c.LastUpdatedDateTime = now
			_ = t.repo.Put(ctx, kindChat, c.ID, c)
			t.notifySubscriptions(ctx, fmt.Sprintf("chats/%s/messages/%s", chatID, req.ID), "created", "#Microsoft.Graph.ChatMessage", req.ID)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, fmt.Sprintf("chats('%s')/messages/$entity", chatID)), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	writeGraphError(w, http.StatusNotFound, "NotFound", "Unknown chat subresource.")
}

// --- Subscriptions (Change Notifications / Webhooks) ---

func (t *Twin) routeSubscriptions(w http.ResponseWriter, r *http.Request, apiVersion string, parts []string) {
	ctx := r.Context()
	if len(parts) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindSubscription)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			subs := make([]Subscription, 0, len(recs))
			for _, rec := range recs {
				var s Subscription
				if err := json.Unmarshal(rec.Payload, &s); err == nil {
					subs = append(subs, s)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "subscriptions"), subs)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req Subscription
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "InvalidRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.Resource) == "" || strings.TrimSpace(req.NotificationURL) == "" || strings.TrimSpace(req.ChangeType) == "" {
				writeGraphError(w, http.StatusBadRequest, "InvalidRequest", "resource, changeType, and notificationUrl are required.")
				return
			}
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			if req.ExpirationDateTime == "" {
				req.ExpirationDateTime = time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
			}
			if req.ApplicationID == "" {
				req.ApplicationID = DefaultClientID
			}
			if err := t.repo.Put(ctx, kindSubscription, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "subscriptions/$entity"), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	subID := parts[0]
	switch r.Method {
	case http.MethodGet:
		var s Subscription
		if err := t.repo.Get(ctx, kindSubscription, subID, &s); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "ResourceNotFound", fmt.Sprintf("Subscription '%s' not found.", subID))
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "subscriptions/$entity"), s)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		var s Subscription
		if err := t.repo.Get(ctx, kindSubscription, subID, &s); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "ResourceNotFound", fmt.Sprintf("Subscription '%s' not found.", subID))
			return
		}
		var patch struct {
			ExpirationDateTime string `json:"expirationDateTime"`
		}
		if err := saasutil.DecodeJSON(r, &patch); err != nil || strings.TrimSpace(patch.ExpirationDateTime) == "" {
			writeGraphError(w, http.StatusBadRequest, "InvalidRequest", "expirationDateTime is required.")
			return
		}
		s.ExpirationDateTime = patch.ExpirationDateTime
		if err := t.repo.Put(ctx, kindSubscription, s.ID, s); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "subscriptions/$entity"), s)

	case http.MethodDelete:
		t.mu.Lock()
		defer t.mu.Unlock()
		deleted, err := t.repo.Delete(ctx, kindSubscription, subID)
		if err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if !deleted {
			writeGraphError(w, http.StatusNotFound, "ResourceNotFound", fmt.Sprintf("Subscription '%s' not found.", subID))
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}

func (t *Twin) notifySubscriptions(ctx context.Context, resourcePath, changeType, odataType, resourceID string) {
	if t.webhooks == nil {
		return
	}
	recs, err := t.repo.List(ctx, kindSubscription)
	if err != nil || len(recs) == 0 {
		return
	}
	now := time.Now().UTC()
	for _, rec := range recs {
		var sub Subscription
		if err := json.Unmarshal(rec.Payload, &sub); err != nil {
			continue
		}
		if sub.ExpirationDateTime != "" {
			if exp, err := parseGraphTime(sub.ExpirationDateTime); err == nil && now.After(exp) {
				continue
			}
		}
		if !subscriptionMatchesChangeType(sub.ChangeType, changeType) {
			continue
		}
		if !subscriptionMatchesResource(sub.Resource, resourcePath) {
			continue
		}

		notif := map[string]any{
			"value": []map[string]any{
				{
					"subscriptionId":                 sub.ID,
					"subscriptionExpirationDateTime": sub.ExpirationDateTime,
					"changeType":                     changeType,
					"resource":                       resourcePath,
					"clientState":                    sub.ClientState,
					"tenantId":                       DefaultTenantID,
					"resourceData": map[string]any{
						"@odata.type": odataType,
						"@odata.id":   resourcePath,
						"id":          resourceID,
					},
				},
			},
		}
		payloadBytes, err := json.Marshal(notif)
		if err != nil {
			continue
		}
		headers := map[string]string{
			"X-Microsoft-Graph-Subscription-Id": sub.ID,
		}
		if sub.ClientState != "" {
			headers["X-Microsoft-Graph-ClientState"] = sub.ClientState
			headers["X-Simverse-Signature-256"] = "sha256=" + saasutil.HMACSHA256Hex(sub.ClientState, payloadBytes)
		}
		t.webhooks.DispatchAsync(sub.ID, changeType, sub.NotificationURL, payloadBytes, headers)
	}
}

func subscriptionMatchesChangeType(subChangeTypes, eventType string) bool {
	for _, part := range strings.Split(subChangeTypes, ",") {
		p := strings.TrimSpace(part)
		if p == "*" || strings.EqualFold(p, eventType) {
			return true
		}
	}
	return false
}

func subscriptionMatchesResource(subResource, eventResource string) bool {
	sr := strings.ToLower(strings.Trim(subResource, "/"))
	er := strings.ToLower(strings.Trim(eventResource, "/"))
	if sr == "" || sr == "*" {
		return true
	}
	if sr == er || strings.HasPrefix(er, sr+"/") {
		return true
	}
	// Map /me/... subscription shortcuts to /users/{id}/... event resources.
	if strings.HasPrefix(sr, "me/") {
		suffix := strings.TrimPrefix(sr, "me/")
		if strings.Contains(er, "/"+suffix) {
			return true
		}
		// Handle mailFolders('Inbox')/messages matching users/{id}/messages/{msgId}
		if strings.HasSuffix(suffix, "/messages") && strings.Contains(er, "/messages/") {
			return true
		}
	}
	return false
}

// --- Security Alerts v2 ---

func (t *Twin) routeSecurity(w http.ResponseWriter, r *http.Request, apiVersion string, parts []string) {
	if len(parts) == 0 || parts[0] != "alerts_v2" {
		writeGraphError(w, http.StatusNotFound, "Request_ResourceNotFound", "Unknown security endpoint.")
		return
	}
	ctx := r.Context()
	sub := parts[1:]

	if len(sub) == 0 {
		switch r.Method {
		case http.MethodGet:
			recs, err := t.repo.List(ctx, kindSecurityAlert)
			if err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			alerts := make([]SecurityAlert, 0, len(recs))
			for _, rec := range recs {
				var a SecurityAlert
				if err := json.Unmarshal(rec.Payload, &a); err == nil {
					alerts = append(alerts, a)
				}
			}
			writeODataCollection(w, r, t.odataContext(apiVersion, "security/alerts_v2"), alerts)

		case http.MethodPost:
			t.mu.Lock()
			defer t.mu.Unlock()
			var req SecurityAlert
			if err := saasutil.DecodeJSON(r, &req); err != nil {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
				return
			}
			if strings.TrimSpace(req.Title) == "" {
				writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "title is required.")
				return
			}
			now := store.NowUTC()
			if req.ID == "" {
				req.ID = store.NewUUIDv7()
			}
			if req.Status == "" {
				req.Status = "new"
			}
			if req.Severity == "" {
				req.Severity = "medium"
			}
			if req.Classification == "" {
				req.Classification = "unknown"
			}
			if req.Determination == "" {
				req.Determination = "unknown"
			}
			req.CreatedDateTime = now
			req.LastUpdateDateTime = now
			if err := t.repo.Put(ctx, kindSecurityAlert, req.ID, req); err != nil {
				writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			t.notifySubscriptions(ctx, "security/alerts_v2/"+req.ID, "created", "#Microsoft.Graph.Security.Alert", req.ID)
			writeODataItem(w, r, http.StatusCreated, t.odataContext(apiVersion, "security/alerts_v2/$entity"), req)

		default:
			writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
		}
		return
	}

	alertID := sub[0]
	switch r.Method {
	case http.MethodGet:
		var a SecurityAlert
		if err := t.repo.Get(ctx, kindSecurityAlert, alertID, &a); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "ResourceNotFound", fmt.Sprintf("Security alert '%s' not found.", alertID))
			return
		}
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "security/alerts_v2/$entity"), a)

	case http.MethodPatch:
		t.mu.Lock()
		defer t.mu.Unlock()
		var a SecurityAlert
		if err := t.repo.Get(ctx, kindSecurityAlert, alertID, &a); errors.Is(err, store.ErrNotFound) {
			writeGraphError(w, http.StatusNotFound, "ResourceNotFound", fmt.Sprintf("Security alert '%s' not found.", alertID))
			return
		}
		var patch map[string]any
		if err := saasutil.DecodeJSON(r, &patch); err != nil {
			writeGraphError(w, http.StatusBadRequest, "Request_BadRequest", "Invalid JSON body.")
			return
		}
		now := store.NowUTC()
		if v, ok := patch["status"].(string); ok && strings.TrimSpace(v) != "" {
			a.Status = strings.TrimSpace(v)
			if strings.EqualFold(a.Status, "resolved") && a.ResolvedDateTime == "" {
				a.ResolvedDateTime = now
			}
		}
		if v, ok := patch["classification"].(string); ok {
			a.Classification = v
		}
		if v, ok := patch["determination"].(string); ok {
			a.Determination = v
		}
		if v, ok := patch["assignedTo"].(string); ok {
			a.AssignedTo = v
		}
		if v, ok := patch["severity"].(string); ok {
			a.Severity = v
		}
		if rawComments, ok := patch["comments"]; ok {
			if b, err := json.Marshal(rawComments); err == nil {
				var comments []AlertComment
				if err := json.Unmarshal(b, &comments); err == nil {
					for i := range comments {
						if comments[i].CreatedDateTime == "" {
							comments[i].CreatedDateTime = now
						}
					}
					a.Comments = append(a.Comments, comments...)
				}
			}
		}
		a.LastUpdateDateTime = now
		if err := t.repo.Put(ctx, kindSecurityAlert, a.ID, a); err != nil {
			writeGraphError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		t.notifySubscriptions(ctx, "security/alerts_v2/"+a.ID, "updated", "#Microsoft.Graph.Security.Alert", a.ID)
		writeODataItem(w, r, http.StatusOK, t.odataContext(apiVersion, "security/alerts_v2/$entity"), a)

	default:
		writeGraphError(w, http.StatusMethodNotAllowed, "Request_MethodNotAllowed", "Method not allowed.")
	}
}
