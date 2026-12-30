package contentful

import (
	"encoding/json"
	"maps"
)

const (
	// DefaultCMAToken is the built-in Content Management API personal access token.
	DefaultCMAToken = "CFPAT-simverse-cma-token"
	// DefaultCDAToken is the built-in Content Delivery API access token.
	DefaultCDAToken = "simverse-cda-delivery-token"
	// DefaultCPAToken is the built-in Content Preview API access token.
	DefaultCPAToken = "simverse-cpa-preview-token"
	// DefaultWebhookSecret is the fallback HMAC-SHA256 signing secret when a webhook does not define one.
	DefaultWebhookSecret = "simverse-contentful-webhook-secret"
	// DefaultLocale is the default space locale used when flattening CDA/CPA fields.
	DefaultLocale = "en-US"
	// DefaultEnvID is the default Contentful environment identifier.
	DefaultEnvID = "master"
	// DefaultUserID is the default simulated Contentful user identifier.
	DefaultUserID = "simverse-user-01"
)

// apiSurface distinguishes Contentful's three host-scoped API surfaces.
type apiSurface string

const (
	surfaceCMA apiSurface = "cma"
	surfaceCDA apiSurface = "cda"
	surfaceCPA apiSurface = "cpa"
)

// Record kinds persisted in store.RecordRepository("contentful").
const (
	kindSpace       = "space"
	kindEnvironment = "environment"
	kindContentType = "content_type"
	kindEntry       = "entry"
	kindAsset       = "asset"
	kindWebhook     = "webhook"
)

// LinkSys describes the sys block of a Contentful Link reference.
type LinkSys struct {
	Type     string `json:"type"`
	LinkType string `json:"linkType"`
	ID       string `json:"id"`
}

// Link represents a standard Contentful resource link.
type Link struct {
	Sys LinkSys `json:"sys"`
}

func makeLink(linkType, id string) *Link {
	return &Link{
		Sys: LinkSys{
			Type:     "Link",
			LinkType: linkType,
			ID:       id,
		},
	}
}

// Sys contains standard Contentful system metadata.
type Sys struct {
	Type             string `json:"type"`
	ID               string `json:"id"`
	Space            *Link  `json:"space,omitempty"`
	Environment      *Link  `json:"environment,omitempty"`
	ContentType      *Link  `json:"contentType,omitempty"`
	Status           *Link  `json:"status,omitempty"`
	Version          int    `json:"version,omitempty"`
	Revision         int    `json:"revision,omitempty"`
	PublishedVersion int    `json:"publishedVersion,omitempty"`
	PublishedCounter int    `json:"publishedCounter,omitempty"`
	FirstPublishedAt string `json:"firstPublishedAt,omitempty"`
	PublishedAt      string `json:"publishedAt,omitempty"`
	ArchivedVersion  int    `json:"archivedVersion,omitempty"`
	ArchivedAt       string `json:"archivedAt,omitempty"`
	CreatedAt        string `json:"createdAt,omitempty"`
	UpdatedAt        string `json:"updatedAt,omitempty"`
	CreatedBy        *Link  `json:"createdBy,omitempty"`
	UpdatedBy        *Link  `json:"updatedBy,omitempty"`
	PublishedBy      *Link  `json:"publishedBy,omitempty"`
	Locale           string `json:"locale,omitempty"`
}

// Collection represents a paginated Contentful Array response.
type Collection struct {
	Sys   CollectionSys `json:"sys"`
	Total int           `json:"total"`
	Skip  int           `json:"skip"`
	Limit int           `json:"limit"`
	Items any           `json:"items"`
}

// CollectionSys is the sys metadata for Contentful Array responses.
type CollectionSys struct {
	Type string `json:"type"`
}

func newCollection(total, skip, limit int, items any) Collection {
	return Collection{
		Sys:   CollectionSys{Type: "Array"},
		Total: total,
		Skip:  skip,
		Limit: limit,
		Items: items,
	}
}

// ErrorSys is the sys metadata for Contentful Error responses.
type ErrorSys struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ErrorResponse matches Contentful's documented API error envelope.
type ErrorResponse struct {
	Sys       ErrorSys       `json:"sys"`
	Message   string         `json:"message"`
	Details   map[string]any `json:"details,omitempty"`
	RequestID string         `json:"requestId,omitempty"`
}

// Space represents a Contentful Space.
type Space struct {
	Sys           Sys    `json:"sys"`
	Name          string `json:"name"`
	DefaultLocale string `json:"defaultLocale,omitempty"`
}

// Environment represents a Contentful Environment within a Space.
type Environment struct {
	Sys  Sys    `json:"sys"`
	Name string `json:"name"`
}

// ContentTypeField defines a single field on a ContentType schema.
type ContentTypeField struct {
	ID          string           `json:"id" yaml:"id"`
	Name        string           `json:"name" yaml:"name"`
	Type        string           `json:"type" yaml:"type"`
	LinkType    string           `json:"linkType,omitempty" yaml:"linkType,omitempty"`
	Items       map[string]any   `json:"items,omitempty" yaml:"items,omitempty"`
	Localized   bool             `json:"localized" yaml:"localized"`
	Required    bool             `json:"required" yaml:"required"`
	Disabled    bool             `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Omitted     bool             `json:"omitted,omitempty" yaml:"omitted,omitempty"`
	Validations []map[string]any `json:"validations,omitempty" yaml:"validations,omitempty"`
}

// ContentType represents a Contentful Content Type definition.
type ContentType struct {
	Sys          Sys                `json:"sys"`
	Name         string             `json:"name"`
	Description  string             `json:"description,omitempty"`
	DisplayField string             `json:"displayField,omitempty"`
	Fields       []ContentTypeField `json:"fields"`
}

// IsPublished reports whether the ContentType currently has a published version.
func (c ContentType) IsPublished() bool {
	return c.Sys.PublishedVersion > 0
}

// Metadata holds optional Contentful resource metadata such as tags.
type Metadata struct {
	Tags []Link `json:"tags"`
}

// Entry represents a Contentful Entry.
// PublishedFields stores the last published snapshot so CDA serves the published
// state while CMA/CPA serve unpublished draft edits.
type Entry struct {
	Sys             Sys            `json:"sys"`
	Fields          map[string]any `json:"fields"`
	Metadata        *Metadata      `json:"metadata,omitempty"`
	PublishedFields map[string]any `json:"-"`
}

// storedEntry is persisted to store.RecordRepository so PublishedFields survives serialization.
type storedEntry struct {
	Sys             Sys            `json:"sys"`
	Fields          map[string]any `json:"fields"`
	Metadata        *Metadata      `json:"metadata,omitempty"`
	PublishedFields map[string]any `json:"publishedFields,omitempty"`
}

func (e Entry) toStored() storedEntry {
	return storedEntry{
		Sys:             e.Sys,
		Fields:          e.Fields,
		Metadata:        e.Metadata,
		PublishedFields: e.PublishedFields,
	}
}

func (s storedEntry) toEntry() Entry {
	fields := s.Fields
	if fields == nil {
		fields = map[string]any{}
	}
	return Entry{
		Sys:             s.Sys,
		Fields:          fields,
		Metadata:        s.Metadata,
		PublishedFields: s.PublishedFields,
	}
}

// IsPublished reports whether the entry is published and not archived.
func (e Entry) IsPublished() bool {
	return e.Sys.PublishedVersion > 0 && e.Sys.ArchivedVersion == 0
}

// IsArchived reports whether the entry is currently archived.
func (e Entry) IsArchived() bool {
	return e.Sys.ArchivedVersion > 0
}

// Asset represents a Contentful Asset.
type Asset struct {
	Sys             Sys            `json:"sys"`
	Fields          map[string]any `json:"fields"`
	Metadata        *Metadata      `json:"metadata,omitempty"`
	PublishedFields map[string]any `json:"-"`
}

type storedAsset struct {
	Sys             Sys            `json:"sys"`
	Fields          map[string]any `json:"fields"`
	Metadata        *Metadata      `json:"metadata,omitempty"`
	PublishedFields map[string]any `json:"publishedFields,omitempty"`
}

func (a Asset) toStored() storedAsset {
	return storedAsset{
		Sys:             a.Sys,
		Fields:          a.Fields,
		Metadata:        a.Metadata,
		PublishedFields: a.PublishedFields,
	}
}

func (s storedAsset) toAsset() Asset {
	fields := s.Fields
	if fields == nil {
		fields = map[string]any{}
	}
	return Asset{
		Sys:             s.Sys,
		Fields:          fields,
		Metadata:        s.Metadata,
		PublishedFields: s.PublishedFields,
	}
}

// IsPublished reports whether the asset is published and not archived.
func (a Asset) IsPublished() bool {
	return a.Sys.PublishedVersion > 0 && a.Sys.ArchivedVersion == 0
}

// IsArchived reports whether the asset is currently archived.
func (a Asset) IsArchived() bool {
	return a.Sys.ArchivedVersion > 0
}

// WebhookHeader defines a custom HTTP header attached to outbound webhook requests.
type WebhookHeader struct {
	Key    string `json:"key" yaml:"key"`
	Value  string `json:"value" yaml:"value"`
	Secret bool   `json:"secret,omitempty" yaml:"secret,omitempty"`
}

// WebhookDefinition represents a Contentful Webhook Definition scoped to a space.
type WebhookDefinition struct {
	Sys               Sys              `json:"sys"`
	Name              string           `json:"name"`
	URL               string           `json:"url"`
	Topics            []string         `json:"topics"`
	HTTPBasicUsername string           `json:"httpBasicUsername,omitempty"`
	HTTPBasicPassword string           `json:"httpBasicPassword,omitempty"`
	Headers           []WebhookHeader  `json:"headers,omitempty"`
	Filters           []map[string]any `json:"filters,omitempty"`
	Active            bool             `json:"active"`
	Secret            string           `json:"secret,omitempty"`
}

// renderEntryForSurface formats an Entry according to CMA, CDA, or CPA conventions.
func renderEntryForSurface(e Entry, surface apiSurface, locale string) Entry {
	if surface == surfaceCMA {
		out := e
		if out.Fields == nil {
			out.Fields = map[string]any{}
		}
		return out
	}

	// CDA uses PublishedFields snapshot; CPA uses latest draft Fields.
	srcFields := e.Fields
	rev := e.Sys.Version
	if surface == surfaceCDA {
		if e.PublishedFields != nil {
			srcFields = e.PublishedFields
		}
		if e.Sys.PublishedCounter > 0 {
			rev = e.Sys.PublishedCounter
		}
	}

	outSys := Sys{
		Type:        "Entry",
		ID:          e.Sys.ID,
		Space:       e.Sys.Space,
		Environment: e.Sys.Environment,
		ContentType: e.Sys.ContentType,
		Revision:    rev,
		CreatedAt:   e.Sys.CreatedAt,
		UpdatedAt:   e.Sys.UpdatedAt,
	}

	var outFields map[string]any
	if locale == "*" {
		outFields = deepCopyMap(srcFields)
	} else {
		if locale == "" {
			locale = DefaultLocale
		}
		outSys.Locale = locale
		outFields = flattenLocalizedFields(srcFields, locale)
	}

	return Entry{
		Sys:      outSys,
		Fields:   outFields,
		Metadata: e.Metadata,
	}
}

// renderAssetForSurface formats an Asset according to CMA, CDA, or CPA conventions.
func renderAssetForSurface(a Asset, surface apiSurface, locale string) Asset {
	if surface == surfaceCMA {
		out := a
		if out.Fields == nil {
			out.Fields = map[string]any{}
		}
		return out
	}

	srcFields := a.Fields
	rev := a.Sys.Version
	if surface == surfaceCDA {
		if a.PublishedFields != nil {
			srcFields = a.PublishedFields
		}
		if a.Sys.PublishedCounter > 0 {
			rev = a.Sys.PublishedCounter
		}
	}

	outSys := Sys{
		Type:        "Asset",
		ID:          a.Sys.ID,
		Space:       a.Sys.Space,
		Environment: a.Sys.Environment,
		Revision:    rev,
		CreatedAt:   a.Sys.CreatedAt,
		UpdatedAt:   a.Sys.UpdatedAt,
	}

	var outFields map[string]any
	if locale == "*" {
		outFields = deepCopyMap(srcFields)
	} else {
		if locale == "" {
			locale = DefaultLocale
		}
		outSys.Locale = locale
		outFields = flattenLocalizedFields(srcFields, locale)
	}

	return Asset{
		Sys:      outSys,
		Fields:   outFields,
		Metadata: a.Metadata,
	}
}

// flattenLocalizedFields unwraps Contentful's {"en-US": val} field maps for a single locale.
// If a field is already unlocalized (not a locale map), it is preserved as-is.
func flattenLocalizedFields(fields map[string]any, locale string) map[string]any {
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		m, ok := v.(map[string]any)
		if !ok {
			out[k] = v
			continue
		}
		if val, exists := m[locale]; exists {
			out[k] = val
			continue
		}
		if locale != DefaultLocale {
			if val, exists := m[DefaultLocale]; exists {
				out[k] = val
				continue
			}
		}
		// If map looks like a non-locale object (e.g. Link or asset file already flattened), preserve it.
		if _, hasSys := m["sys"]; hasSys {
			out[k] = v
			continue
		}
		if _, hasURL := m["url"]; hasURL {
			out[k] = v
			continue
		}
		// Pick deterministic single entry if it's a single-locale map.
		if len(m) == 1 {
			for _, only := range m {
				out[k] = only
			}
			continue
		}
		out[k] = v
	}
	return out
}

func deepCopyMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	b, err := json.Marshal(m)
	if err != nil {
		cp := make(map[string]any, len(m))
		maps.Copy(cp, m)
		return cp
	}
	var cp map[string]any
	if err := json.Unmarshal(b, &cp); err != nil || cp == nil {
		cp = make(map[string]any, len(m))
		maps.Copy(cp, m)
	}
	return cp
}
