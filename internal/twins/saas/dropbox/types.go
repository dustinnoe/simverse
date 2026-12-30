package dropbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

const (
	// DefaultBearerToken is the built-in Bearer access token for Dropbox API v2 endpoints.
	DefaultBearerToken = "sl.simverse_dropbox_access_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 application client ID.
	DefaultOAuthClientID = "simverse-dropbox-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 application client secret.
	DefaultOAuthClientSecret = "simverse-dropbox-secret"

	defaultAccountID       = "dbid:AAH4f99T0taONIb-OurWxbNQ6ywGRopQngc"
	defaultUserUID         = 12345678
	defaultSpaceAllocation = int64(2 * 1024 * 1024 * 1024) // 2 GiB
	defaultDropboxScopes   = "account_info.read files.metadata.write files.metadata.read files.content.write files.content.read sharing.write sharing.read"

	recordKindEntry      = "entry"
	recordKindBlob       = "blob"
	recordKindSharedLink = "shared_link"
	recordKindCursor     = "cursor"
	recordKindWebhook    = "webhook"
	recordKindAccount    = "account"
	recordKindMeta       = "meta"
)

// TaggedValue represents a simple Dropbox union tag object, e.g. {".tag": "individual"}.
type TaggedValue struct {
	Tag string `json:".tag"`
}

// TaggedString unmarshals either a plain JSON string ("public") or a Dropbox tagged object ({".tag": "public"}).
type TaggedString string

func (s *TaggedString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = ""
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		*s = TaggedString(str)
		return nil
	}
	var obj struct {
		Tag string `json:".tag"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	*s = TaggedString(obj.Tag)
	return nil
}

// WriteMode represents Dropbox's upload write mode ("add", "overwrite", or {".tag":"update","update":"<rev>"}).
type WriteMode struct {
	Tag    string `json:".tag"`
	Update string `json:"update,omitempty"`
}

func (m *WriteMode) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		m.Tag = "add"
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		m.Tag = str
		return nil
	}
	type rawMode WriteMode
	var rm rawMode
	if err := json.Unmarshal(data, &rm); err != nil {
		return err
	}
	*m = WriteMode(rm)
	return nil
}

// AccountName mirrors Dropbox's users.Name object.
type AccountName struct {
	GivenName       string `json:"given_name"`
	Surname         string `json:"surname"`
	FamiliarName    string `json:"familiar_name"`
	DisplayName     string `json:"display_name"`
	AbbreviatedName string `json:"abbreviated_name"`
}

// RootInfo mirrors Dropbox's common.RootInfo object.
type RootInfo struct {
	Tag             string `json:".tag"`
	RootNamespaceID string `json:"root_namespace_id"`
	HomeNamespaceID string `json:"home_namespace_id"`
}

// FullAccount mirrors Dropbox's users.FullAccount object.
type FullAccount struct {
	AccountID     string      `json:"account_id"`
	Name          AccountName `json:"name"`
	Email         string      `json:"email"`
	EmailVerified bool        `json:"email_verified"`
	Disabled      bool        `json:"disabled"`
	Country       string      `json:"country"`
	Locale        string      `json:"locale"`
	ReferralLink  string      `json:"referral_link"`
	IsPaired      bool        `json:"is_paired"`
	AccountType   TaggedValue `json:"account_type"`
	RootInfo      RootInfo    `json:"root_info"`
}

// SpaceAllocation mirrors Dropbox's users.SpaceAllocation union.
type SpaceAllocation struct {
	Tag       string `json:".tag"`
	Allocated int64  `json:"allocated"`
}

// SpaceUsage mirrors Dropbox's users.SpaceUsage object.
type SpaceUsage struct {
	Used       int64           `json:"used"`
	Allocation SpaceAllocation `json:"allocation"`
}

// Entry represents a stored file or folder entry in Dropbox.
// It serializes directly to Dropbox's FileMetadata or FolderMetadata schema.
type Entry struct {
	Tag            string `json:".tag"` // "file" or "folder"
	ID             string `json:"id"`
	Name           string `json:"name"`
	PathLower      string `json:"path_lower"`
	PathDisplay    string `json:"path_display"`
	ClientModified string `json:"client_modified,omitempty"`
	ServerModified string `json:"server_modified,omitempty"`
	Rev            string `json:"rev,omitempty"`
	Size           int64  `json:"size,omitempty"`
	IsDownloadable *bool  `json:"is_downloadable,omitempty"`
	ContentHash    string `json:"content_hash,omitempty"`
	Seq            int64  `json:"-"`
}

// storedEntry wraps Entry with internal sequence metadata persisted in the store.
type storedEntry struct {
	Entry
	Seq int64 `json:"_seq"`
}

// fileBlob stores raw file content bytes persisted separately from metadata.
type fileBlob struct {
	ID   string `json:"id"`
	Data []byte `json:"data"`
}

// LinkPermissions mirrors Dropbox's sharing.LinkPermissions object.
type LinkPermissions struct {
	ResolvedVisibility  TaggedValue `json:"resolved_visibility"`
	RequestedVisibility TaggedValue `json:"requested_visibility,omitempty"`
	CanRevoke           bool        `json:"can_revoke"`
	AllowDownload       bool        `json:"allow_download"`
}

// SharedLinkMetadata mirrors Dropbox's sharing.FileLinkMetadata / FolderLinkMetadata.
type SharedLinkMetadata struct {
	Tag             string          `json:".tag"` // "file" or "folder"
	URL             string          `json:"url"`
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	PathLower       string          `json:"path_lower"`
	LinkPermissions LinkPermissions `json:"link_permissions"`
	ClientModified  string          `json:"client_modified,omitempty"`
	ServerModified  string          `json:"server_modified,omitempty"`
	Rev             string          `json:"rev,omitempty"`
	Size            int64           `json:"size,omitempty"`
}

// listCursor persists pagination and delta state for list_folder/continue.
type listCursor struct {
	Cursor    string  `json:"cursor"`
	PathLower string  `json:"path_lower"`
	Recursive bool    `json:"recursive"`
	Limit     int     `json:"limit"`
	Offset    int     `json:"offset"`
	Items     []Entry `json:"items,omitempty"`
	LastSeq   int64   `json:"last_seq"`
}

// searchCursor persists pagination state for search/continue_v2.
type searchCursor struct {
	Cursor  string        `json:"cursor"`
	Matches []SearchMatch `json:"matches,omitempty"`
	Offset  int           `json:"offset"`
	Limit   int           `json:"limit"`
}

// SearchMatch mirrors Dropbox's files.SearchMatchV2.
type SearchMatch struct {
	Metadata SearchMatchMetadata `json:"metadata"`
}

// SearchMatchMetadata mirrors Dropbox's files.MetadataV2 union.
type SearchMatchMetadata struct {
	Tag      string `json:".tag"`
	Metadata Entry  `json:"metadata"`
}

// WebhookConfig stores a configured outbound Dropbox webhook subscription.
type WebhookConfig struct {
	ID     string   `json:"id"`
	URL    string   `json:"url"`
	Secret string   `json:"secret,omitempty"`
	Events []string `json:"events,omitempty"`
	Active bool     `json:"active"`
}

// twinMeta persists monotonic sequence counters and quota configuration.
type twinMeta struct {
	Seq             int64 `json:"seq"`
	SpaceAllocation int64 `json:"space_allocation,omitempty"`
}

// dropboxErrorEnvelope matches Dropbox HTTP API v2 error responses.
type dropboxErrorEnvelope struct {
	ErrorSummary string `json:"error_summary"`
	Error        any    `json:"error"`
}

// computeContentHash implements the official Dropbox content_hash algorithm:
// split into 4 MiB blocks, SHA-256 each block, concatenate raw digests, SHA-256 the result.
func computeContentHash(data []byte) string {
	const blockSize = 4 * 1024 * 1024
	if len(data) == 0 {
		h := sha256.Sum256(nil)
		return hex.EncodeToString(h[:])
	}
	overall := sha256.New()
	for offset := 0; offset < len(data); offset += blockSize {
		end := offset + blockSize
		if end > len(data) {
			end = len(data)
		}
		blockHash := sha256.Sum256(data[offset:end])
		_, _ = overall.Write(blockHash[:])
	}
	return hex.EncodeToString(overall.Sum(nil))
}

// normalizePath validates and normalizes a non-root Dropbox path (e.g. "/Docs/File.txt").
// Returns displayPath, lowerPath, and whether the path is valid.
func normalizePath(raw string) (display string, lower string, ok bool) {
	p := strings.TrimSpace(raw)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", "", false
	}
	if strings.Contains(p, "\x00") || strings.Contains(p, "\\") {
		return "", "", false
	}
	cleaned := path.Clean(p)
	if cleaned == "/" || cleaned == "." || !strings.HasPrefix(cleaned, "/") {
		return "", "", false
	}
	// Reject path traversal segments that were collapsed from ".."
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", "", false
		}
	}
	return cleaned, strings.ToLower(cleaned), true
}

// normalizeFolderListPath validates a path for list_folder / search_v2 where "" (or "/") represents root.
func normalizeFolderListPath(raw string) (display string, lower string, isRoot bool, ok bool) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "", "", true, true
	}
	d, l, valid := normalizePath(p)
	return d, l, false, valid
}

// parentPath returns the parent directory of a normalized Dropbox path, or "" if direct child of root.
func parentPath(normalized string) string {
	dir := path.Dir(normalized)
	if dir == "/" || dir == "." {
		return ""
	}
	return dir
}

// autorenamePath generates the next available non-conflicting path following Dropbox conventions:
// "/dir/report.pdf" -> "/dir/report (1).pdf", "/dir/folder" -> "/dir/folder (1)".
func autorenamePath(displayPath string, isFolder bool, exists func(lower string) bool) (string, string) {
	dir := path.Dir(displayPath)
	base := path.Base(displayPath)

	var stem, ext string
	if !isFolder {
		ext = path.Ext(base)
		// Treat dotfiles like ".gitignore" as having no extension.
		if ext == base {
			ext = ""
		}
		stem = strings.TrimSuffix(base, ext)
	} else {
		stem = base
	}

	for n := 1; n < 10000; n++ {
		candidateName := fmt.Sprintf("%s (%d)%s", stem, n, ext)
		var candidate string
		if dir == "/" || dir == "." {
			candidate = "/" + candidateName
		} else {
			candidate = dir + "/" + candidateName
		}
		lower := strings.ToLower(candidate)
		if !exists(lower) {
			return candidate, lower
		}
	}
	return displayPath, strings.ToLower(displayPath)
}

func boolPtr(v bool) *bool {
	return &v
}

// asciiEscapeJSON escapes non-ASCII runes as \uXXXX so JSON is safe inside HTTP headers
// like Dropbox-API-Result (per Dropbox's HTTP header encoding specification).
func asciiEscapeJSON(b []byte) string {
	var out strings.Builder
	out.Grow(len(b))
	for _, r := range string(b) {
		if r < 0x80 {
			out.WriteRune(r)
		} else {
			fmt.Fprintf(&out, "\\u%04x", r)
		}
	}
	return out.String()
}
