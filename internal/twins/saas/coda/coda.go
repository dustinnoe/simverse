package coda

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	// DefaultAPIToken is the built-in Coda API Bearer token.
	DefaultAPIToken = "simverse-coda-api-token"
	// DefaultUserName is the default display name returned by /apis/v1/whoami.
	DefaultUserName = "Simverse User"
	// DefaultUserLoginID is the default login email returned by /apis/v1/whoami.
	DefaultUserLoginID = "simverse@example.com"
	// DefaultWorkspaceID is the default Coda workspace ID.
	DefaultWorkspaceID = "ws-simverse01"
	// DefaultOrgID is the default Coda organization ID.
	DefaultOrgID = "org-simverse01"
	// DefaultFolderID is the default Coda folder ID.
	DefaultFolderID = "fl-simverse01"

	defaultPageLimit = 25
	maxPageLimit     = 100
	maxRowsLimit     = 500
)

// Compile-time verification that Twin satisfies core.SaaSTwin.
var _ core.SaaSTwin = (*Twin)(nil)

// WorkspaceReference represents a Coda workspace reference.
type WorkspaceReference struct {
	ID             string `json:"id" yaml:"id"`
	Type           string `json:"type" yaml:"type"`
	OrganizationID string `json:"organizationId,omitempty" yaml:"organizationId,omitempty"`
	BrowserLink    string `json:"browserLink" yaml:"browserLink"`
}

// FolderReference represents a Coda folder reference.
type FolderReference struct {
	ID          string `json:"id" yaml:"id"`
	Type        string `json:"type" yaml:"type"`
	BrowserLink string `json:"browserLink" yaml:"browserLink"`
	Name        string `json:"name,omitempty" yaml:"name,omitempty"`
}

// Icon represents a Coda icon metadata object.
type Icon struct {
	Name        string `json:"name" yaml:"name"`
	Type        string `json:"type" yaml:"type"`
	BrowserLink string `json:"browserLink,omitempty" yaml:"browserLink,omitempty"`
}

// Image represents a cover image on a page.
type Image struct {
	BrowserLink string `json:"browserLink" yaml:"browserLink"`
	Type        string `json:"type,omitempty" yaml:"type,omitempty"`
}

// PersonValue represents a Coda user reference on pages and docs.
type PersonValue struct {
	Name  string `json:"name" yaml:"name"`
	Email string `json:"email" yaml:"email"`
}

// DocSize reports counts of objects in a doc.
type DocSize struct {
	TotalRowCount      int  `json:"totalRowCount"`
	TableAndViewCount  int  `json:"tableAndViewCount"`
	PageCount          int  `json:"pageCount"`
	OverAPISizeLimit   bool `json:"overApiSizeLimit"`
}

// DocReference is a compact reference to another doc (e.g. sourceDoc).
type DocReference struct {
	ID          string `json:"id" yaml:"id"`
	Type        string `json:"type" yaml:"type"`
	Href        string `json:"href" yaml:"href"`
	BrowserLink string `json:"browserLink" yaml:"browserLink"`
}

// Doc represents a Coda document.
type Doc struct {
	ID          string             `json:"id" yaml:"id"`
	Type        string             `json:"type" yaml:"type"`
	Href        string             `json:"href" yaml:"href"`
	BrowserLink string             `json:"browserLink" yaml:"browserLink"`
	Icon        *Icon              `json:"icon,omitempty" yaml:"icon,omitempty"`
	Name        string             `json:"name" yaml:"name"`
	Owner       string             `json:"owner" yaml:"owner"`
	OwnerName   string             `json:"ownerName" yaml:"ownerName"`
	DocSize     *DocSize           `json:"docSize,omitempty" yaml:"docSize,omitempty"`
	SourceDoc   *DocReference      `json:"sourceDoc,omitempty" yaml:"sourceDoc,omitempty"`
	CreatedAt   string             `json:"createdAt" yaml:"createdAt"`
	UpdatedAt   string             `json:"updatedAt" yaml:"updatedAt"`
	Workspace   WorkspaceReference `json:"workspace" yaml:"workspace"`
	Folder      FolderReference    `json:"folder" yaml:"folder"`
	WorkspaceID string             `json:"workspaceId" yaml:"workspaceId"`
	FolderID    string             `json:"folderId" yaml:"folderId"`
	Published   bool               `json:"published,omitempty" yaml:"published,omitempty"`
	RootPageID  string             `json:"rootPageId,omitempty" yaml:"rootPageId,omitempty"`
	Timezone    string             `json:"timezone,omitempty" yaml:"timezone,omitempty"`
	Seq         int64              `json:"-"`
}

type storedDoc struct {
	Seq int64 `json:"seq"`
	Doc Doc   `json:"doc"`
}

// PageReference is a compact reference to a Coda page.
type PageReference struct {
	ID          string `json:"id" yaml:"id"`
	Type        string `json:"type" yaml:"type"`
	Href        string `json:"href" yaml:"href"`
	BrowserLink string `json:"browserLink" yaml:"browserLink"`
	Name        string `json:"name" yaml:"name"`
}

// Page represents a Coda page inside a doc.
type Page struct {
	ID                  string          `json:"id" yaml:"id"`
	Type                string          `json:"type" yaml:"type"`
	Href                string          `json:"href" yaml:"href"`
	BrowserLink         string          `json:"browserLink" yaml:"browserLink"`
	Name                string          `json:"name" yaml:"name"`
	Subtitle            string          `json:"subtitle,omitempty" yaml:"subtitle,omitempty"`
	Icon                *Icon           `json:"icon,omitempty" yaml:"icon,omitempty"`
	Image               *Image          `json:"image,omitempty" yaml:"image,omitempty"`
	ContentType         string          `json:"contentType" yaml:"contentType"`
	IsHidden            bool            `json:"isHidden" yaml:"isHidden"`
	IsEffectivelyHidden bool            `json:"isEffectivelyHidden" yaml:"isEffectivelyHidden"`
	Parent              *PageReference  `json:"parent,omitempty" yaml:"parent,omitempty"`
	Children            []PageReference `json:"children" yaml:"children"`
	Authors             []PersonValue   `json:"authors,omitempty" yaml:"authors,omitempty"`
	CreatedAt           string          `json:"createdAt" yaml:"createdAt"`
	CreatedBy           *PersonValue    `json:"createdBy,omitempty" yaml:"createdBy,omitempty"`
	UpdatedAt           string          `json:"updatedAt" yaml:"updatedAt"`
	UpdatedBy           *PersonValue    `json:"updatedBy,omitempty" yaml:"updatedBy,omitempty"`
	ContentFormat       string          `json:"contentFormat,omitempty" yaml:"contentFormat,omitempty"`
	Content             string          `json:"content,omitempty" yaml:"content,omitempty"`
}

type storedPage struct {
	DocID        string `json:"docId"`
	ParentPageID string `json:"parentPageId,omitempty"`
	Seq          int64  `json:"seq"`
	Page         Page   `json:"page"`
}

// ColumnFormat describes a Coda column's data format.
type ColumnFormat struct {
	Type    string `json:"type" yaml:"type"`
	IsArray bool   `json:"isArray" yaml:"isArray"`
}

// ColumnReference is a compact reference to a Coda column.
type ColumnReference struct {
	ID   string `json:"id" yaml:"id"`
	Type string `json:"type" yaml:"type"`
	Href string `json:"href" yaml:"href"`
}

// Column represents a Coda table column definition.
type Column struct {
	ID           string          `json:"id" yaml:"id"`
	Type         string          `json:"type" yaml:"type"`
	Href         string          `json:"href" yaml:"href"`
	Name         string          `json:"name" yaml:"name"`
	Parent       *TableReference `json:"parent,omitempty" yaml:"parent,omitempty"`
	Display      bool            `json:"display,omitempty" yaml:"display,omitempty"`
	Calculated   bool            `json:"calculated,omitempty" yaml:"calculated,omitempty"`
	Formula      string          `json:"formula,omitempty" yaml:"formula,omitempty"`
	DefaultValue string          `json:"defaultValue,omitempty" yaml:"defaultValue,omitempty"`
	Format       ColumnFormat    `json:"format" yaml:"format"`
	Visible      *bool           `json:"-"`
}

// TableReference is a compact reference to a Coda table or view.
type TableReference struct {
	ID          string         `json:"id" yaml:"id"`
	Type        string         `json:"type" yaml:"type"`
	TableType   string         `json:"tableType" yaml:"tableType"`
	Href        string         `json:"href" yaml:"href"`
	BrowserLink string         `json:"browserLink" yaml:"browserLink"`
	Name        string         `json:"name" yaml:"name"`
	Parent      *PageReference `json:"parent,omitempty" yaml:"parent,omitempty"`
}

// Table represents a Coda table or view inside a doc.
type Table struct {
	ID            string           `json:"id" yaml:"id"`
	Type          string           `json:"type" yaml:"type"`
	TableType     string           `json:"tableType" yaml:"tableType"`
	Href          string           `json:"href" yaml:"href"`
	BrowserLink   string           `json:"browserLink" yaml:"browserLink"`
	Name          string           `json:"name" yaml:"name"`
	Parent        *PageReference   `json:"parent,omitempty" yaml:"parent,omitempty"`
	ParentTable   *TableReference  `json:"parentTable,omitempty" yaml:"parentTable,omitempty"`
	DisplayColumn *ColumnReference `json:"displayColumn,omitempty" yaml:"displayColumn,omitempty"`
	RowCount      int              `json:"rowCount" yaml:"rowCount"`
	Sorts         []map[string]any `json:"sorts" yaml:"sorts"`
	Layout        string           `json:"layout" yaml:"layout"`
	CreatedAt     string           `json:"createdAt" yaml:"createdAt"`
	UpdatedAt     string           `json:"updatedAt" yaml:"updatedAt"`
}

type storedTable struct {
	DocID   string   `json:"docId"`
	Seq     int64    `json:"seq"`
	Table   Table    `json:"table"`
	Columns []Column `json:"columns"`
}

// Row represents a Coda table row.
type Row struct {
	ID          string          `json:"id" yaml:"id"`
	Type        string          `json:"type" yaml:"type"`
	Href        string          `json:"href" yaml:"href"`
	Name        string          `json:"name" yaml:"name"`
	Index       int             `json:"index" yaml:"index"`
	BrowserLink string          `json:"browserLink" yaml:"browserLink"`
	CreatedAt   string          `json:"createdAt" yaml:"createdAt"`
	UpdatedAt   string          `json:"updatedAt" yaml:"updatedAt"`
	Values      map[string]any  `json:"values" yaml:"values"`
	Parent      *TableReference `json:"parent,omitempty" yaml:"parent,omitempty"`
}

type storedRow struct {
	DocID   string `json:"docId"`
	TableID string `json:"tableId"`
	Seq     int64  `json:"seq"`
	Row     Row    `json:"row"`
}

// CellEdit represents a single column/value cell update in Coda's rows API.
type CellEdit struct {
	Column string `json:"column" yaml:"column"`
	Value  any    `json:"value" yaml:"value"`
}

// RowEdit represents a row payload in POST /rows or PUT /rows/{rowIdOrName}.
type RowEdit struct {
	Cells []CellEdit `json:"cells" yaml:"cells"`
}

// ButtonEvent records a button push event on a table row.
type ButtonEvent struct {
	ID         string `json:"id"`
	RequestID  string `json:"requestId"`
	DocID      string `json:"docId"`
	TableID    string `json:"tableId"`
	RowID      string `json:"rowId"`
	ColumnID   string `json:"columnId"`
	ColumnName string `json:"columnName"`
	Actor      string `json:"actor"`
	PushedAt   string `json:"pushedAt"`
}

type mutationRecord struct {
	RequestID string `json:"requestId"`
	Completed bool   `json:"completed"`
	Action    string `json:"action"`
	CreatedAt string `json:"createdAt"`
}

// Webhook represents a seeded outbound webhook subscription for Coda events.
type Webhook struct {
	ID     string   `json:"id" yaml:"id"`
	DocID  string   `json:"docId,omitempty" yaml:"docId,omitempty"`
	URL    string   `json:"url" yaml:"url"`
	Secret string   `json:"secret,omitempty" yaml:"secret,omitempty"`
	Events []string `json:"events,omitempty" yaml:"events,omitempty"`
	Active bool     `json:"active" yaml:"active"`
}

// Twin implements the Coda REST API v1 SaaS twin (coda.<tld>).
type Twin struct {
	tld      string
	repo     *store.RecordRepository
	auth     *saasutil.AuthStore
	webhooks *saasutil.WebhookDispatcher
	mu       sync.Mutex
	seq      int64
}

// New creates a new Coda SaaS twin backed by the unified store.
func New(tld string, st *store.Store) *Twin {
	repo := st.NewRepository("coda")
	defaults := []saasutil.Credential{
		{
			ID:       "default-coda-token",
			Kind:     saasutil.AuthKindBearer,
			Token:    DefaultAPIToken,
			Owner:    DefaultUserName,
			Email:    DefaultUserLoginID,
			TenantID: DefaultWorkspaceID,
			Metadata: map[string]string{
				"tokenName":      "Simverse Default API Token",
				"organizationId": DefaultOrgID,
			},
		},
	}
	return &Twin{
		tld:      tld,
		repo:     repo,
		auth:     saasutil.NewAuthStore(repo, defaults),
		webhooks: saasutil.NewWebhookDispatcher(repo),
	}
}

// Name returns the canonical Simverse twin name.
func (t *Twin) Name() string { return "coda" }

// Hostnames returns the virtual hostnames routed to the Coda twin.
func (t *Twin) Hostnames() []string {
	return []string{"coda." + t.tld}
}

// Handler returns the HTTP handler for the Coda twin.
func (t *Twin) Handler() http.Handler {
	return http.HandlerFunc(t.serveHTTP)
}

// Reset wipes all persisted Coda twin records and resets internal counters.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq = 0
	return t.repo.ClearTwin(ctx)
}

// ListButtonEvents returns all recorded button push events persisted for this twin.
func (t *Twin) ListButtonEvents(ctx context.Context) ([]ButtonEvent, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.listButtonEventsLocked(ctx, "", "", "", "")
}

// Seed populates initial Coda credentials, docs, pages, tables, columns, rows, and webhooks.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if data == nil {
		return nil
	}
	if err := t.auth.SeedFromMap(ctx, data, saasutil.AuthKindBearer); err != nil {
		return fmt.Errorf("seed coda auth: %w", err)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}

	type seedColumn struct {
		ID           string        `json:"id"`
		Name         string        `json:"name"`
		Display      bool          `json:"display"`
		Calculated   bool          `json:"calculated"`
		Formula      string        `json:"formula"`
		DefaultValue string        `json:"defaultValue"`
		Format       *ColumnFormat `json:"format"`
		Type         string        `json:"type"`
	}
	type seedRow struct {
		ID        string         `json:"id"`
		DocID     string         `json:"docId"`
		TableID   string         `json:"tableId"`
		Table     string         `json:"table"`
		Name      string         `json:"name"`
		Values    map[string]any `json:"values"`
		Cells     []CellEdit     `json:"cells"`
		CreatedAt string         `json:"createdAt"`
		UpdatedAt string         `json:"updatedAt"`
	}
	type seedTable struct {
		ID            string       `json:"id"`
		DocID         string       `json:"docId"`
		Name          string       `json:"name"`
		TableType     string       `json:"tableType"`
		ParentPageID  string       `json:"parentPageId"`
		DisplayColumn string       `json:"displayColumn"`
		Layout        string       `json:"layout"`
		Columns       []seedColumn `json:"columns"`
		Rows          []seedRow    `json:"rows"`
		CreatedAt     string       `json:"createdAt"`
		UpdatedAt     string       `json:"updatedAt"`
	}
	type seedPage struct {
		ID            string `json:"id"`
		DocID         string `json:"docId"`
		Name          string `json:"name"`
		Subtitle      string `json:"subtitle"`
		IconName      string `json:"iconName"`
		ImageURL      string `json:"imageUrl"`
		ParentPageID  string `json:"parentPageId"`
		ContentType   string `json:"contentType"`
		IsHidden      bool   `json:"isHidden"`
		ContentFormat string `json:"contentFormat"`
		Content       string `json:"content"`
		CreatedAt     string `json:"createdAt"`
		UpdatedAt     string `json:"updatedAt"`
	}
	type seedDoc struct {
		ID          string      `json:"id"`
		Name        string      `json:"name"`
		Title       string      `json:"title"`
		Owner       string      `json:"owner"`
		OwnerName   string      `json:"ownerName"`
		WorkspaceID string      `json:"workspaceId"`
		FolderID    string      `json:"folderId"`
		Published   bool        `json:"published"`
		Timezone    string      `json:"timezone"`
		CreatedAt   string      `json:"createdAt"`
		UpdatedAt   string      `json:"updatedAt"`
		Pages       []seedPage  `json:"pages"`
		Tables      []seedTable `json:"tables"`
	}
	type seedWebhook struct {
		ID     string   `json:"id"`
		DocID  string   `json:"docId"`
		URL    string   `json:"url"`
		Secret string   `json:"secret"`
		Events []string `json:"events"`
		Active *bool    `json:"active"`
	}

	var seed struct {
		Docs     []seedDoc     `json:"docs"`
		Pages    []seedPage    `json:"pages"`
		Tables   []seedTable   `json:"tables"`
		Rows     []seedRow     `json:"rows"`
		Webhooks []seedWebhook `json:"webhooks"`
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		return fmt.Errorf("decode coda seed: %w", err)
	}

	now := store.NowUTC()

	putPage := func(docID string, sp seedPage) (Page, error) {
		pageID := sp.ID
		if pageID == "" {
			pageID = saasutil.RandomID("canvas-", 6)
		}
		ct := sp.CreatedAt
		if ct == "" {
			ct = now
		}
		ut := sp.UpdatedAt
		if ut == "" {
			ut = ct
		}
		contentType := sp.ContentType
		if contentType == "" {
			contentType = "canvas"
		}
		var icon *Icon
		if sp.IconName != "" {
			icon = &Icon{Name: sp.IconName, Type: "icon"}
		}
		var img *Image
		if sp.ImageURL != "" {
			img = &Image{BrowserLink: sp.ImageURL}
		}
		p := Page{
			ID:                  pageID,
			Type:                "page",
			Href:                t.pageHref(docID, pageID),
			BrowserLink:         t.pageBrowserLink(docID, pageID),
			Name:                sp.Name,
			Subtitle:            sp.Subtitle,
			Icon:                icon,
			Image:               img,
			ContentType:         contentType,
			IsHidden:            sp.IsHidden,
			IsEffectivelyHidden: sp.IsHidden,
			Children:            []PageReference{},
			CreatedAt:           ct,
			UpdatedAt:           ut,
			ContentFormat:       sp.ContentFormat,
			Content:             sp.Content,
		}
		t.seq++
		if err := t.repo.Put(ctx, "page", pageKey(docID, p.ID), storedPage{
			DocID:        docID,
			ParentPageID: sp.ParentPageID,
			Seq:          t.seq,
			Page:         p,
		}); err != nil {
			return Page{}, err
		}
		return p, nil
	}

	putRow := func(docID string, stbl *storedTable, sr seedRow) error {
		rowID := sr.ID
		if rowID == "" {
			rowID = saasutil.RandomID("i-", 6)
		}
		ct := sr.CreatedAt
		if ct == "" {
			ct = now
		}
		ut := sr.UpdatedAt
		if ut == "" {
			ut = ct
		}
		vals := make(map[string]any)
		for k, v := range sr.Values {
			colID := resolveColumnIDOrKeep(stbl.Columns, k)
			vals[colID] = v
		}
		for _, cell := range sr.Cells {
			colID := resolveColumnIDOrKeep(stbl.Columns, cell.Column)
			vals[colID] = cell.Value
		}
		rowName := sr.Name
		if rowName == "" {
			rowName = computeRowName(stbl, vals)
		}
		t.seq++
		r := Row{
			ID:          rowID,
			Type:        "row",
			Href:        t.rowHref(docID, stbl.Table.ID, rowID),
			Name:        rowName,
			BrowserLink: t.rowBrowserLink(docID, stbl.Table.ID, rowID),
			CreatedAt:   ct,
			UpdatedAt:   ut,
			Values:      vals,
			Parent:      tableToRef(stbl.Table),
		}
		return t.repo.Put(ctx, "row", rowKey(docID, stbl.Table.ID, r.ID), storedRow{
			DocID:   docID,
			TableID: stbl.Table.ID,
			Seq:     t.seq,
			Row:     r,
		})
	}

	putTable := func(docID string, st seedTable) (*storedTable, error) {
		tableID := st.ID
		if tableID == "" {
			tableID = saasutil.RandomID("grid-", 6)
		}
		tableType := st.TableType
		if tableType == "" {
			tableType = "table"
		}
		layout := st.Layout
		if layout == "" {
			layout = "default"
		}
		ct := st.CreatedAt
		if ct == "" {
			ct = now
		}
		ut := st.UpdatedAt
		if ut == "" {
			ut = ct
		}

		var parentRef *PageReference
		if st.ParentPageID != "" {
			if p, ok, err := t.resolvePageLocked(ctx, docID, st.ParentPageID); err == nil && ok {
				ref := pageToRef(p.Page)
				parentRef = &ref
			}
		}

		tbl := Table{
			ID:          tableID,
			Type:        "table",
			TableType:   tableType,
			Href:        t.tableHref(docID, tableID),
			BrowserLink: t.tableBrowserLink(docID, tableID),
			Name:        st.Name,
			Parent:      parentRef,
			Sorts:       []map[string]any{},
			Layout:      layout,
			CreatedAt:   ct,
			UpdatedAt:   ut,
		}
		tblRef := tableToRef(tbl)

		cols := make([]Column, 0, len(st.Columns))
		for _, sc := range st.Columns {
			colID := sc.ID
			if colID == "" {
				colID = saasutil.RandomID("c-", 5)
			}
			fmtObj := ColumnFormat{Type: "text"}
			if sc.Format != nil {
				fmtObj = *sc.Format
				if fmtObj.Type == "" {
					fmtObj.Type = "text"
				}
			} else if sc.Type != "" && sc.Type != "column" {
				fmtObj.Type = sc.Type
			}
			cols = append(cols, Column{
				ID:           colID,
				Type:         "column",
				Href:         t.columnHref(docID, tableID, colID),
				Name:         sc.Name,
				Parent:       tblRef,
				Display:      sc.Display,
				Calculated:   sc.Calculated,
				Formula:      sc.Formula,
				DefaultValue: sc.DefaultValue,
				Format:       fmtObj,
			})
		}

		assignDisplayColumn(&tbl, cols, st.DisplayColumn)

		t.seq++
		stbl := storedTable{
			DocID:   docID,
			Seq:     t.seq,
			Table:   tbl,
			Columns: cols,
		}
		if err := t.repo.Put(ctx, "table", tableKey(docID, tbl.ID), stbl); err != nil {
			return nil, err
		}
		for _, sr := range st.Rows {
			if err := putRow(docID, &stbl, sr); err != nil {
				return nil, err
			}
		}
		return &stbl, nil
	}

	for _, sd := range seed.Docs {
		docID := sd.ID
		if docID == "" {
			docID = saasutil.RandomID("doc-", 6)
		}
		name := sd.Name
		if name == "" {
			name = sd.Title
		}
		owner := sd.Owner
		if owner == "" {
			owner = DefaultUserLoginID
		}
		ownerName := sd.OwnerName
		if ownerName == "" {
			ownerName = DefaultUserName
		}
		wsID := sd.WorkspaceID
		if wsID == "" {
			wsID = DefaultWorkspaceID
		}
		flID := sd.FolderID
		if flID == "" {
			flID = DefaultFolderID
		}
		ct := sd.CreatedAt
		if ct == "" {
			ct = now
		}
		ut := sd.UpdatedAt
		if ut == "" {
			ut = ct
		}
		doc := Doc{
			ID:          docID,
			Type:        "doc",
			Href:        t.docHref(docID),
			BrowserLink: t.docBrowserLink(docID),
			Name:        name,
			Owner:       owner,
			OwnerName:   ownerName,
			CreatedAt:   ct,
			UpdatedAt:   ut,
			WorkspaceID: wsID,
			FolderID:    flID,
			Workspace:   t.workspaceRef(wsID, DefaultOrgID),
			Folder:      t.folderRef(flID, ""),
			Published:   sd.Published,
			Timezone:    sd.Timezone,
		}
		t.seq++
		if err := t.repo.Put(ctx, "doc", doc.ID, storedDoc{Seq: t.seq, Doc: doc}); err != nil {
			return err
		}
		for _, sp := range sd.Pages {
			if _, err := putPage(doc.ID, sp); err != nil {
				return err
			}
		}
		for _, st := range sd.Tables {
			if _, err := putTable(doc.ID, st); err != nil {
				return err
			}
		}
	}

	for _, sp := range seed.Pages {
		if sp.DocID == "" {
			continue
		}
		if _, err := putPage(sp.DocID, sp); err != nil {
			return err
		}
	}

	for _, st := range seed.Tables {
		if st.DocID == "" {
			continue
		}
		if _, err := putTable(st.DocID, st); err != nil {
			return err
		}
	}

	for _, sr := range seed.Rows {
		if sr.DocID == "" {
			continue
		}
		tableRef := sr.TableID
		if tableRef == "" {
			tableRef = sr.Table
		}
		stbl, ok, err := t.resolveTableLocked(ctx, sr.DocID, tableRef)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := putRow(sr.DocID, stbl, sr); err != nil {
			return err
		}
	}

	for _, sw := range seed.Webhooks {
		if strings.TrimSpace(sw.URL) == "" {
			continue
		}
		whID := sw.ID
		if whID == "" {
			whID = saasutil.RandomID("wh-", 6)
		}
		active := true
		if sw.Active != nil {
			active = *sw.Active
		}
		events := sw.Events
		if len(events) == 0 {
			events = []string{"*"}
		}
		wh := Webhook{
			ID:     whID,
			DocID:  sw.DocID,
			URL:    sw.URL,
			Secret: sw.Secret,
			Events: events,
			Active: active,
		}
		if err := t.repo.Put(ctx, "webhook", wh.ID, wh); err != nil {
			return err
		}
	}

	return nil
}

// --- Error Formatting ---

func writeCodaError(w http.ResponseWriter, status int, message string) {
	statusMsg := http.StatusText(status)
	if statusMsg == "" {
		statusMsg = "Error"
	}
	if message == "" {
		message = statusMsg
	}
	saasutil.WriteJSON(w, status, map[string]any{
		"statusCode":    status,
		"statusMessage": statusMsg,
		"message":       message,
	})
}

func writeUnauthorized(w http.ResponseWriter) {
	writeCodaError(w, http.StatusUnauthorized, "Unauthorized")
}

// --- HTTP Routing & Authentication ---

func (t *Twin) authenticate(r *http.Request) (saasutil.Credential, bool) {
	tok, ok := saasutil.ExtractBearer(r)
	if !ok {
		return saasutil.Credential{}, false
	}
	return t.auth.ValidateToken(
		r.Context(),
		tok,
		saasutil.AuthKindBearer,
		saasutil.AuthKindAPIKey,
		saasutil.AuthKindToken,
		saasutil.AuthKindOAuthAccess,
	)
}

func (t *Twin) serveHTTP(w http.ResponseWriter, r *http.Request) {
	parts := splitPathSegments(r.URL)

	if len(parts) == 0 {
		if r.Method == http.MethodGet {
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"service":    "simverse-coda",
				"status":     "ok",
				"apiVersion": "v1",
			})
			return
		}
		writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	// Enforce Bearer authentication on all /apis/v1/* routes.
	if len(parts) < 2 || parts[0] != "apis" || parts[1] != "v1" {
		writeCodaError(w, http.StatusNotFound, "Not Found")
		return
	}

	cred, ok := t.authenticate(r)
	if !ok {
		writeUnauthorized(w)
		return
	}

	rest := parts[2:]
	if len(rest) == 0 {
		writeCodaError(w, http.StatusNotFound, "Not Found")
		return
	}

	switch rest[0] {
	case "whoami":
		if len(rest) != 1 {
			writeCodaError(w, http.StatusNotFound, "Not Found")
			return
		}
		if r.Method != http.MethodGet {
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleWhoami(w, cred)

	case "mutationStatus":
		if len(rest) != 2 {
			writeCodaError(w, http.StatusNotFound, "Not Found")
			return
		}
		if r.Method != http.MethodGet {
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		t.handleMutationStatus(w, r, rest[1])

	case "docs":
		t.routeDocs(w, r, rest[1:], cred)

	default:
		writeCodaError(w, http.StatusNotFound, "Not Found")
	}
}

// --- Identity: GET /apis/v1/whoami ---

func (t *Twin) handleWhoami(w http.ResponseWriter, cred saasutil.Credential) {
	name := cred.Owner
	if name == "" {
		name = DefaultUserName
	}
	loginID := cred.Email
	if loginID == "" && cred.Metadata != nil {
		loginID = cred.Metadata["loginId"]
	}
	if loginID == "" {
		loginID = DefaultUserLoginID
	}
	wsID := cred.TenantID
	if wsID == "" && cred.Metadata != nil {
		wsID = cred.Metadata["workspaceId"]
	}
	if wsID == "" {
		wsID = DefaultWorkspaceID
	}
	orgID := DefaultOrgID
	if cred.Metadata != nil && cred.Metadata["organizationId"] != "" {
		orgID = cred.Metadata["organizationId"]
	}
	tokenName := cred.ID
	if cred.Metadata != nil && cred.Metadata["tokenName"] != "" {
		tokenName = cred.Metadata["tokenName"]
	}
	if tokenName == "" {
		tokenName = "api-token"
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"name":      name,
		"loginId":   loginID,
		"type":      "user",
		"scoped":    len(cred.Scopes) > 0,
		"tokenName": tokenName,
		"href":      t.baseAPIURL() + "/whoami",
		"workspace": t.workspaceRef(wsID, orgID),
	})
}

func (t *Twin) handleMutationStatus(w http.ResponseWriter, r *http.Request, requestID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var rec mutationRecord
	if err := t.repo.Get(r.Context(), "mutation", requestID, &rec); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Mutation %q not found", requestID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"completed": rec.Completed,
	})
}

// --- Docs Routing & Handlers ---

func (t *Twin) routeDocs(w http.ResponseWriter, r *http.Request, rest []string, cred saasutil.Credential) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListDocs(w, r, cred)
		case http.MethodPost:
			t.handleCreateDoc(w, r, cred)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	docID := rest[0]
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleGetDoc(w, r, docID)
		case http.MethodDelete:
			t.handleDeleteDoc(w, r, docID)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	switch rest[1] {
	case "pages":
		t.routePages(w, r, docID, rest[2:], cred)
	case "tables":
		t.routeTables(w, r, docID, rest[2:], cred)
	default:
		writeCodaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListDocs(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	docs, err := t.listDocsLocked(ctx)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	queryStr := strings.ToLower(strings.TrimSpace(q.Get("query")))
	wsFilter := strings.TrimSpace(q.Get("workspaceId"))
	flFilter := strings.TrimSpace(q.Get("folderId"))
	sourceFilter := strings.TrimSpace(q.Get("sourceDoc"))
	isOwnerParam := strings.TrimSpace(q.Get("isOwner"))
	isPublishedParam := strings.TrimSpace(q.Get("isPublished"))

	callerLogin := credLoginID(cred)
	filtered := make([]Doc, 0, len(docs))
	for _, d := range docs {
		if queryStr != "" && !strings.Contains(strings.ToLower(d.Name), queryStr) {
			continue
		}
		if wsFilter != "" && d.WorkspaceID != wsFilter {
			continue
		}
		if flFilter != "" && d.FolderID != flFilter {
			continue
		}
		if sourceFilter != "" && (d.SourceDoc == nil || d.SourceDoc.ID != sourceFilter) {
			continue
		}
		if isOwnerParam != "" {
			wantOwner, err := strconv.ParseBool(isOwnerParam)
			if err == nil {
				isOwner := strings.EqualFold(d.Owner, callerLogin)
				if isOwner != wantOwner {
					continue
				}
			}
		}
		if isPublishedParam != "" {
			wantPub, err := strconv.ParseBool(isPublishedParam)
			if err == nil && d.Published != wantPub {
				continue
			}
		}
		d.DocSize = t.computeDocSizeLocked(ctx, d.ID)
		filtered = append(filtered, d)
	}

	limit := saasutil.IntQuery(r, "limit", defaultPageLimit, maxPageLimit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	offset := decodePageToken(q.Get("pageToken"))
	page, hasMore := saasutil.PaginateSlice(filtered, offset, limit)

	baseHref := t.baseAPIURL() + "/docs"
	resp := map[string]any{
		"items": page,
		"href":  buildPageLink(baseHref, r.URL.Query(), ""),
	}
	if hasMore {
		nextTok := encodePageToken(offset + len(page))
		resp["nextPageToken"] = nextTok
		resp["nextPageLink"] = buildPageLink(baseHref, r.URL.Query(), nextTok)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreateDoc(w http.ResponseWriter, r *http.Request, cred saasutil.Credential) {
	type canvasContentReq struct {
		Format  string `json:"format"`
		Content string `json:"content"`
	}
	type pageContentReq struct {
		Type          string            `json:"type"`
		CanvasContent *canvasContentReq `json:"canvasContent"`
		URL           string            `json:"url"`
	}
	type initialPageReq struct {
		Name        string          `json:"name"`
		Subtitle    string          `json:"subtitle"`
		IconName    string          `json:"iconName"`
		ImageURL    string          `json:"imageUrl"`
		PageContent *pageContentReq `json:"pageContent"`
	}
	var req struct {
		Title       string          `json:"title"`
		SourceDoc   string          `json:"sourceDoc"`
		Timezone    string          `json:"timezone"`
		FolderID    string          `json:"folderId"`
		WorkspaceID string          `json:"workspaceId"`
		InitialPage *initialPageReq `json:"initialPage"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}

	req.Title = strings.TrimSpace(req.Title)
	req.SourceDoc = strings.TrimSpace(req.SourceDoc)
	if req.Title == "" && req.SourceDoc == "" {
		writeCodaError(w, http.StatusBadRequest, "title is required")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	var sourceRef *DocReference
	var sourceDoc *Doc
	if req.SourceDoc != "" {
		sd, err := t.getDocLocked(ctx, req.SourceDoc)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Source doc %q not found", req.SourceDoc))
				return
			}
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		sourceDoc = &sd
		if req.Title == "" {
			req.Title = "Copy of " + sd.Name
		}
		sourceRef = &DocReference{
			ID:          sd.ID,
			Type:        "doc",
			Href:        sd.Href,
			BrowserLink: sd.BrowserLink,
		}
	}

	wsID := strings.TrimSpace(req.WorkspaceID)
	if wsID == "" {
		wsID = credWorkspaceID(cred)
	}
	flID := strings.TrimSpace(req.FolderID)
	if flID == "" {
		flID = DefaultFolderID
	}
	now := store.NowUTC()
	docID := saasutil.RandomID("doc-", 6)
	owner := credLoginID(cred)
	ownerName := credDisplayName(cred)

	doc := Doc{
		ID:          docID,
		Type:        "doc",
		Href:        t.docHref(docID),
		BrowserLink: t.docBrowserLink(docID),
		Name:        req.Title,
		Owner:       owner,
		OwnerName:   ownerName,
		SourceDoc:   sourceRef,
		CreatedAt:   now,
		UpdatedAt:   now,
		WorkspaceID: wsID,
		FolderID:    flID,
		Workspace:   t.workspaceRef(wsID, DefaultOrgID),
		Folder:      t.folderRef(flID, ""),
		Timezone:    req.Timezone,
	}

	if sourceDoc != nil {
		if err := t.cloneDocContentsLocked(ctx, sourceDoc.ID, doc.ID, now); err != nil {
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	if req.InitialPage != nil {
		pageName := strings.TrimSpace(req.InitialPage.Name)
		if pageName == "" {
			pageName = "Page 1"
		}
		pageID := saasutil.RandomID("canvas-", 6)
		contentType := "canvas"
		var contentFmt, contentBody string
		if req.InitialPage.PageContent != nil {
			if req.InitialPage.PageContent.Type != "" {
				contentType = req.InitialPage.PageContent.Type
			}
			if req.InitialPage.PageContent.CanvasContent != nil {
				contentFmt = req.InitialPage.PageContent.CanvasContent.Format
				contentBody = req.InitialPage.PageContent.CanvasContent.Content
			}
		}
		var icon *Icon
		if req.InitialPage.IconName != "" {
			icon = &Icon{Name: req.InitialPage.IconName, Type: "icon"}
		}
		var img *Image
		if req.InitialPage.ImageURL != "" {
			img = &Image{BrowserLink: req.InitialPage.ImageURL}
		}
		author := &PersonValue{Name: ownerName, Email: owner}
		p := Page{
			ID:                  pageID,
			Type:                "page",
			Href:                t.pageHref(doc.ID, pageID),
			BrowserLink:         t.pageBrowserLink(doc.ID, pageID),
			Name:                pageName,
			Subtitle:            req.InitialPage.Subtitle,
			Icon:                icon,
			Image:               img,
			ContentType:         contentType,
			IsHidden:            false,
			IsEffectivelyHidden: false,
			Children:            []PageReference{},
			Authors:             []PersonValue{*author},
			CreatedAt:           now,
			CreatedBy:           author,
			UpdatedAt:           now,
			UpdatedBy:           author,
			ContentFormat:       contentFmt,
			Content:             contentBody,
		}
		t.seq++
		if err := t.repo.Put(ctx, "page", pageKey(doc.ID, p.ID), storedPage{
			DocID: doc.ID,
			Seq:   t.seq,
			Page:  p,
		}); err != nil {
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		doc.RootPageID = p.ID
	}

	t.seq++
	if err := t.repo.Put(ctx, "doc", doc.ID, storedDoc{Seq: t.seq, Doc: doc}); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	reqID := t.recordMutationLocked(ctx, "doc.created")
	doc.DocSize = t.computeDocSizeLocked(ctx, doc.ID)

	resp := structToMap(doc)
	resp["requestId"] = reqID
	t.dispatchWebhooksLocked(ctx, doc.ID, "doc.created", map[string]any{
		"event":     "doc.created",
		"requestId": reqID,
		"doc":       doc,
	})
	saasutil.WriteJSON(w, http.StatusCreated, resp)
}

func (t *Twin) handleGetDoc(w http.ResponseWriter, r *http.Request, docID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	doc, err := t.getDocLocked(ctx, docID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	doc.DocSize = t.computeDocSizeLocked(ctx, doc.ID)
	saasutil.WriteJSON(w, http.StatusOK, doc)
}

func (t *Twin) handleDeleteDoc(w http.ResponseWriter, r *http.Request, docID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Cascade delete pages, tables, rows, and button events for this doc.
	if pages, err := t.listStoredPagesLocked(ctx, docID); err == nil {
		for _, sp := range pages {
			_, _ = t.repo.Delete(ctx, "page", pageKey(docID, sp.Page.ID))
		}
	}
	if tables, err := t.listStoredTablesLocked(ctx, docID); err == nil {
		for _, stbl := range tables {
			if rows, err := t.listStoredRowsLocked(ctx, docID, stbl.Table.ID); err == nil {
				for _, sr := range rows {
					_, _ = t.repo.Delete(ctx, "row", rowKey(docID, stbl.Table.ID, sr.Row.ID))
				}
			}
			_, _ = t.repo.Delete(ctx, "table", tableKey(docID, stbl.Table.ID))
		}
	}
	if events, err := t.listButtonEventsLocked(ctx, docID, "", "", ""); err == nil {
		for _, ev := range events {
			_, _ = t.repo.Delete(ctx, "button_event", ev.ID)
		}
	}

	if _, err := t.repo.Delete(ctx, "doc", docID); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	reqID := t.recordMutationLocked(ctx, "doc.deleted")
	t.dispatchWebhooksLocked(ctx, docID, "doc.deleted", map[string]any{
		"event":     "doc.deleted",
		"requestId": reqID,
		"docId":     docID,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"requestId": reqID,
	})
}

// --- Pages Routing & Handlers ---

func (t *Twin) routePages(w http.ResponseWriter, r *http.Request, docID string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListPages(w, r, docID)
		case http.MethodPost:
			t.handleCreatePage(w, r, docID, cred)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	case 1:
		pageRef := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetPage(w, r, docID, pageRef)
		case http.MethodPut:
			t.handleUpdatePage(w, r, docID, pageRef, cred)
		case http.MethodDelete:
			t.handleDeletePage(w, r, docID, pageRef)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
	default:
		writeCodaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListPages(w http.ResponseWriter, r *http.Request, docID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	storedPages, err := t.listStoredPagesLocked(ctx, docID)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hydrated := hydratePages(storedPages)

	limit := saasutil.IntQuery(r, "limit", defaultPageLimit, maxPageLimit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	offset := decodePageToken(r.URL.Query().Get("pageToken"))
	pageSlice, hasMore := saasutil.PaginateSlice(hydrated, offset, limit)

	baseHref := t.docHref(docID) + "/pages"
	resp := map[string]any{
		"items": pageSlice,
		"href":  buildPageLink(baseHref, r.URL.Query(), ""),
	}
	if hasMore {
		nextTok := encodePageToken(offset + len(pageSlice))
		resp["nextPageToken"] = nextTok
		resp["nextPageLink"] = buildPageLink(baseHref, r.URL.Query(), nextTok)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreatePage(w http.ResponseWriter, r *http.Request, docID string, cred saasutil.Credential) {
	type canvasContentReq struct {
		Format  string `json:"format"`
		Content string `json:"content"`
	}
	type pageContentReq struct {
		Type          string            `json:"type"`
		CanvasContent *canvasContentReq `json:"canvasContent"`
		URL           string            `json:"url"`
	}
	var req struct {
		Name         string          `json:"name"`
		Subtitle     string          `json:"subtitle"`
		IconName     string          `json:"iconName"`
		ImageURL     string          `json:"imageUrl"`
		ParentPageID string          `json:"parentPageId"`
		PageContent  *pageContentReq `json:"pageContent"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeCodaError(w, http.StatusBadRequest, "name is required")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	parentID := ""
	if strings.TrimSpace(req.ParentPageID) != "" {
		parent, ok, err := t.resolvePageLocked(ctx, docID, req.ParentPageID)
		if err != nil {
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Parent page %q not found", req.ParentPageID))
			return
		}
		parentID = parent.Page.ID
	}

	now := store.NowUTC()
	pageID := saasutil.RandomID("canvas-", 6)
	contentType := "canvas"
	var contentFmt, contentBody string
	if req.PageContent != nil {
		if req.PageContent.Type != "" {
			contentType = req.PageContent.Type
		}
		if req.PageContent.CanvasContent != nil {
			contentFmt = req.PageContent.CanvasContent.Format
			contentBody = req.PageContent.CanvasContent.Content
		}
	}
	var icon *Icon
	if req.IconName != "" {
		icon = &Icon{Name: req.IconName, Type: "icon"}
	}
	var img *Image
	if req.ImageURL != "" {
		img = &Image{BrowserLink: req.ImageURL}
	}
	author := &PersonValue{Name: credDisplayName(cred), Email: credLoginID(cred)}
	p := Page{
		ID:                  pageID,
		Type:                "page",
		Href:                t.pageHref(docID, pageID),
		BrowserLink:         t.pageBrowserLink(docID, pageID),
		Name:                req.Name,
		Subtitle:            req.Subtitle,
		Icon:                icon,
		Image:               img,
		ContentType:         contentType,
		IsHidden:            false,
		IsEffectivelyHidden: false,
		Children:            []PageReference{},
		Authors:             []PersonValue{*author},
		CreatedAt:           now,
		CreatedBy:           author,
		UpdatedAt:           now,
		UpdatedBy:           author,
		ContentFormat:       contentFmt,
		Content:             contentBody,
	}

	t.seq++
	if err := t.repo.Put(ctx, "page", pageKey(docID, p.ID), storedPage{
		DocID:        docID,
		ParentPageID: parentID,
		Seq:          t.seq,
		Page:         p,
	}); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.touchDocLocked(ctx, docID, now)

	reqID := t.recordMutationLocked(ctx, "page.created")
	t.dispatchWebhooksLocked(ctx, docID, "page.created", map[string]any{
		"event":     "page.created",
		"requestId": reqID,
		"docId":     docID,
		"page":      p,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"id":          p.ID,
		"requestId":   reqID,
		"type":        "page",
		"name":        p.Name,
		"href":        p.Href,
		"browserLink": p.BrowserLink,
	})
}

func (t *Twin) handleGetPage(w http.ResponseWriter, r *http.Request, docID, pageRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	target, ok, err := t.resolvePageLocked(ctx, docID, pageRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Page %q not found", pageRef))
		return
	}

	allPages, err := t.listStoredPagesLocked(ctx, docID)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	hydrated := hydratePages(allPages)
	for _, p := range hydrated {
		if p.ID == target.Page.ID {
			saasutil.WriteJSON(w, http.StatusOK, p)
			return
		}
	}
	saasutil.WriteJSON(w, http.StatusOK, target.Page)
}

func (t *Twin) handleUpdatePage(w http.ResponseWriter, r *http.Request, docID, pageRef string, cred saasutil.Credential) {
	type canvasContentReq struct {
		Format  string `json:"format"`
		Content string `json:"content"`
	}
	type contentUpdateReq struct {
		InsertionMode string            `json:"insertionMode"`
		CanvasContent *canvasContentReq `json:"canvasContent"`
	}
	var req struct {
		Name          *string           `json:"name"`
		Subtitle      *string           `json:"subtitle"`
		IconName      *string           `json:"iconName"`
		ImageURL      *string           `json:"imageUrl"`
		IsHidden      *bool             `json:"isHidden"`
		ContentUpdate *contentUpdateReq `json:"contentUpdate"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	sp, ok, err := t.resolvePageLocked(ctx, docID, pageRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Page %q not found", pageRef))
		return
	}

	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed == "" {
			writeCodaError(w, http.StatusBadRequest, "name cannot be empty")
			return
		}
		sp.Page.Name = trimmed
	}
	if req.Subtitle != nil {
		sp.Page.Subtitle = *req.Subtitle
	}
	if req.IconName != nil {
		if *req.IconName == "" {
			sp.Page.Icon = nil
		} else {
			sp.Page.Icon = &Icon{Name: *req.IconName, Type: "icon"}
		}
	}
	if req.ImageURL != nil {
		if *req.ImageURL == "" {
			sp.Page.Image = nil
		} else {
			sp.Page.Image = &Image{BrowserLink: *req.ImageURL}
		}
	}
	if req.IsHidden != nil {
		sp.Page.IsHidden = *req.IsHidden
		sp.Page.IsEffectivelyHidden = *req.IsHidden
	}
	if req.ContentUpdate != nil && req.ContentUpdate.CanvasContent != nil {
		mode := strings.ToLower(strings.TrimSpace(req.ContentUpdate.InsertionMode))
		if mode == "" {
			mode = "replace"
		}
		switch mode {
		case "replace":
			sp.Page.Content = req.ContentUpdate.CanvasContent.Content
		case "append":
			if sp.Page.Content != "" && req.ContentUpdate.CanvasContent.Content != "" {
				sp.Page.Content = sp.Page.Content + "\n" + req.ContentUpdate.CanvasContent.Content
			} else {
				sp.Page.Content += req.ContentUpdate.CanvasContent.Content
			}
		default:
			writeCodaError(w, http.StatusBadRequest, fmt.Sprintf("Unsupported insertionMode %q", req.ContentUpdate.InsertionMode))
			return
		}
		if req.ContentUpdate.CanvasContent.Format != "" {
			sp.Page.ContentFormat = req.ContentUpdate.CanvasContent.Format
		}
	}

	now := store.NowUTC()
	sp.Page.UpdatedAt = now
	sp.Page.UpdatedBy = &PersonValue{Name: credDisplayName(cred), Email: credLoginID(cred)}

	if err := t.repo.Put(ctx, "page", pageKey(docID, sp.Page.ID), *sp); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.touchDocLocked(ctx, docID, now)

	reqID := t.recordMutationLocked(ctx, "page.updated")
	t.dispatchWebhooksLocked(ctx, docID, "page.updated", map[string]any{
		"event":     "page.updated",
		"requestId": reqID,
		"docId":     docID,
		"page":      sp.Page,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"id":        sp.Page.ID,
		"requestId": reqID,
		"name":      sp.Page.Name,
		"href":      sp.Page.Href,
	})
}

func (t *Twin) handleDeletePage(w http.ResponseWriter, r *http.Request, docID, pageRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	sp, ok, err := t.resolvePageLocked(ctx, docID, pageRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Page %q not found", pageRef))
		return
	}

	if _, err := t.repo.Delete(ctx, "page", pageKey(docID, sp.Page.ID)); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Detach parent reference on any child pages.
	if pages, err := t.listStoredPagesLocked(ctx, docID); err == nil {
		for _, child := range pages {
			if child.ParentPageID == sp.Page.ID {
				child.ParentPageID = ""
				_ = t.repo.Put(ctx, "page", pageKey(docID, child.Page.ID), child)
			}
		}
	}
	t.touchDocLocked(ctx, docID, store.NowUTC())

	reqID := t.recordMutationLocked(ctx, "page.deleted")
	t.dispatchWebhooksLocked(ctx, docID, "page.deleted", map[string]any{
		"event":     "page.deleted",
		"requestId": reqID,
		"docId":     docID,
		"pageId":    sp.Page.ID,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"id":        sp.Page.ID,
		"requestId": reqID,
	})
}

// --- Tables, Columns, Rows & Buttons Routing ---

func (t *Twin) routeTables(w http.ResponseWriter, r *http.Request, docID string, rest []string, cred saasutil.Credential) {
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			t.handleListTables(w, r, docID)
		case http.MethodPost:
			t.handleCreateTable(w, r, docID)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}

	tableRef := rest[0]
	if len(rest) == 1 {
		if r.Method == http.MethodGet {
			t.handleGetTable(w, r, docID, tableRef)
			return
		}
		writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	switch rest[1] {
	case "columns":
		if r.Method != http.MethodGet {
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		if len(rest) == 2 {
			t.handleListColumns(w, r, docID, tableRef)
			return
		}
		if len(rest) == 3 {
			t.handleGetColumn(w, r, docID, tableRef, rest[2])
			return
		}
		writeCodaError(w, http.StatusNotFound, "Not Found")

	case "rows":
		t.routeRows(w, r, docID, tableRef, rest[2:], cred)

	default:
		writeCodaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListTables(w http.ResponseWriter, r *http.Request, docID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	storedTables, err := t.listStoredTablesLocked(ctx, docID)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	typeFilter := make(map[string]bool)
	if rawTypes := strings.TrimSpace(q.Get("tableTypes")); rawTypes != "" {
		for _, part := range strings.Split(rawTypes, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p != "" {
				typeFilter[p] = true
			}
		}
	}

	items := make([]Table, 0, len(storedTables))
	for _, stbl := range storedTables {
		if len(typeFilter) > 0 && !typeFilter[strings.ToLower(stbl.Table.TableType)] {
			continue
		}
		tbl := stbl.Table
		if rows, err := t.listStoredRowsLocked(ctx, docID, tbl.ID); err == nil {
			tbl.RowCount = len(rows)
		}
		items = append(items, tbl)
	}

	if strings.EqualFold(strings.TrimSpace(q.Get("sortBy")), "name") {
		sort.Slice(items, func(i, j int) bool {
			return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
		})
	}

	limit := saasutil.IntQuery(r, "limit", defaultPageLimit, maxPageLimit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	offset := decodePageToken(q.Get("pageToken"))
	pageSlice, hasMore := saasutil.PaginateSlice(items, offset, limit)

	baseHref := t.docHref(docID) + "/tables"
	resp := map[string]any{
		"items": pageSlice,
		"href":  buildPageLink(baseHref, q, ""),
	}
	if hasMore {
		nextTok := encodePageToken(offset + len(pageSlice))
		resp["nextPageToken"] = nextTok
		resp["nextPageLink"] = buildPageLink(baseHref, q, nextTok)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreateTable(w http.ResponseWriter, r *http.Request, docID string) {
	type colReq struct {
		ID           string        `json:"id"`
		Name         string        `json:"name"`
		Display      bool          `json:"display"`
		Calculated   bool          `json:"calculated"`
		Formula      string        `json:"formula"`
		DefaultValue string        `json:"defaultValue"`
		Format       *ColumnFormat `json:"format"`
		Type         string        `json:"type"`
	}
	var req struct {
		ID            string   `json:"id"`
		Name          string   `json:"name"`
		TableType     string   `json:"tableType"`
		ParentPageID  string   `json:"parentPageId"`
		Parent        *struct {
			ID string `json:"id"`
		} `json:"parent"`
		DisplayColumn string   `json:"displayColumn"`
		Layout        string   `json:"layout"`
		Columns       []colReq `json:"columns"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeCodaError(w, http.StatusBadRequest, "name is required")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	parentPageRefStr := strings.TrimSpace(req.ParentPageID)
	if parentPageRefStr == "" && req.Parent != nil {
		parentPageRefStr = strings.TrimSpace(req.Parent.ID)
	}
	var parentRef *PageReference
	if parentPageRefStr != "" {
		sp, ok, err := t.resolvePageLocked(ctx, docID, parentPageRefStr)
		if err != nil {
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !ok {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Parent page %q not found", parentPageRefStr))
			return
		}
		ref := pageToRef(sp.Page)
		parentRef = &ref
	}

	tableID := strings.TrimSpace(req.ID)
	if tableID == "" {
		tableID = saasutil.RandomID("grid-", 6)
	}
	tableType := strings.TrimSpace(req.TableType)
	if tableType == "" {
		tableType = "table"
	}
	if tableType != "table" && tableType != "view" {
		writeCodaError(w, http.StatusBadRequest, fmt.Sprintf("Invalid tableType %q; must be 'table' or 'view'", tableType))
		return
	}
	layout := strings.TrimSpace(req.Layout)
	if layout == "" {
		layout = "default"
	}

	now := store.NowUTC()
	tbl := Table{
		ID:          tableID,
		Type:        "table",
		TableType:   tableType,
		Href:        t.tableHref(docID, tableID),
		BrowserLink: t.tableBrowserLink(docID, tableID),
		Name:        req.Name,
		Parent:      parentRef,
		RowCount:    0,
		Sorts:       []map[string]any{},
		Layout:      layout,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	tblRef := tableToRef(tbl)

	cols := make([]Column, 0, len(req.Columns))
	for _, cr := range req.Columns {
		colName := strings.TrimSpace(cr.Name)
		if colName == "" {
			writeCodaError(w, http.StatusBadRequest, "Each column must have a non-empty name")
			return
		}
		colID := strings.TrimSpace(cr.ID)
		if colID == "" {
			colID = saasutil.RandomID("c-", 5)
		}
		fmtObj := ColumnFormat{Type: "text"}
		if cr.Format != nil {
			fmtObj = *cr.Format
			if fmtObj.Type == "" {
				fmtObj.Type = "text"
			}
		} else if cr.Type != "" && cr.Type != "column" {
			fmtObj.Type = cr.Type
		}
		cols = append(cols, Column{
			ID:           colID,
			Type:         "column",
			Href:         t.columnHref(docID, tableID, colID),
			Name:         colName,
			Parent:       tblRef,
			Display:      cr.Display,
			Calculated:   cr.Calculated,
			Formula:      cr.Formula,
			DefaultValue: cr.DefaultValue,
			Format:       fmtObj,
		})
	}
	assignDisplayColumn(&tbl, cols, req.DisplayColumn)

	t.seq++
	stbl := storedTable{
		DocID:   docID,
		Seq:     t.seq,
		Table:   tbl,
		Columns: cols,
	}
	if err := t.repo.Put(ctx, "table", tableKey(docID, tbl.ID), stbl); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.touchDocLocked(ctx, docID, now)

	reqID := t.recordMutationLocked(ctx, "table.created")
	resp := structToMap(tbl)
	resp["columns"] = cols
	resp["requestId"] = reqID
	saasutil.WriteJSON(w, http.StatusCreated, resp)
}

func (t *Twin) handleGetTable(w http.ResponseWriter, r *http.Request, docID, tableRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	tbl := stbl.Table
	if rows, err := t.listStoredRowsLocked(ctx, docID, tbl.ID); err == nil {
		tbl.RowCount = len(rows)
	}
	saasutil.WriteJSON(w, http.StatusOK, tbl)
}

func (t *Twin) handleListColumns(w http.ResponseWriter, r *http.Request, docID, tableRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	cols := stbl.Columns
	if cols == nil {
		cols = []Column{}
	}

	limit := saasutil.IntQuery(r, "limit", defaultPageLimit, maxPageLimit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	offset := decodePageToken(r.URL.Query().Get("pageToken"))
	pageSlice, hasMore := saasutil.PaginateSlice(cols, offset, limit)

	baseHref := t.tableHref(docID, stbl.Table.ID) + "/columns"
	resp := map[string]any{
		"items": pageSlice,
		"href":  buildPageLink(baseHref, r.URL.Query(), ""),
	}
	if hasMore {
		nextTok := encodePageToken(offset + len(pageSlice))
		resp["nextPageToken"] = nextTok
		resp["nextPageLink"] = buildPageLink(baseHref, r.URL.Query(), nextTok)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleGetColumn(w http.ResponseWriter, r *http.Request, docID, tableRef, colRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	col, found := findColumn(stbl.Columns, colRef)
	if !found {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Column %q not found", colRef))
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, col)
}

// --- Rows & Buttons Routing and Handlers ---

func (t *Twin) routeRows(w http.ResponseWriter, r *http.Request, docID, tableRef string, rest []string, cred saasutil.Credential) {
	switch len(rest) {
	case 0:
		switch r.Method {
		case http.MethodGet:
			t.handleListRows(w, r, docID, tableRef)
		case http.MethodPost:
			t.handleUpsertRows(w, r, docID, tableRef)
		case http.MethodDelete:
			t.handleBatchDeleteRows(w, r, docID, tableRef)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}

	case 1:
		rowRef := rest[0]
		switch r.Method {
		case http.MethodGet:
			t.handleGetRow(w, r, docID, tableRef, rowRef)
		case http.MethodPut:
			t.handleUpdateRow(w, r, docID, tableRef, rowRef)
		case http.MethodDelete:
			t.handleDeleteRow(w, r, docID, tableRef, rowRef)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}

	case 3:
		if rest[1] != "buttons" {
			writeCodaError(w, http.StatusNotFound, "Not Found")
			return
		}
		rowRef, colRef := rest[0], rest[2]
		switch r.Method {
		case http.MethodPost:
			t.handlePushButton(w, r, docID, tableRef, rowRef, colRef, cred)
		case http.MethodGet:
			t.handleListButtonEvents(w, r, docID, tableRef, rowRef, colRef)
		default:
			writeCodaError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}

	default:
		writeCodaError(w, http.StatusNotFound, "Not Found")
	}
}

func (t *Twin) handleListRows(w http.ResponseWriter, r *http.Request, docID, tableRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	storedRows, err := t.listStoredRowsLocked(ctx, docID, stbl.Table.ID)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	useColNames, _ := strconv.ParseBool(strings.TrimSpace(q.Get("useColumnNames")))

	// Optional query=<columnIdOrName>:<value> filter.
	rawQuery := strings.TrimSpace(q.Get("query"))
	var filterColKey, filterVal string
	hasFilter := false
	if rawQuery != "" {
		colPart, valPart, ok := parseCodaRowQuery(rawQuery)
		if !ok {
			writeCodaError(w, http.StatusBadRequest, "Invalid query parameter; expected <columnIdOrName>:<value>")
			return
		}
		if col, found := findColumn(stbl.Columns, colPart); found {
			filterColKey = col.ID
		} else {
			filterColKey = colPart
		}
		filterVal = valPart
		hasFilter = true
	}

	// Optional sortBy: natural (default), createdAt, updatedAt.
	sortBy := strings.ToLower(strings.TrimSpace(q.Get("sortBy")))
	if sortBy == "createdat" {
		sort.SliceStable(storedRows, func(i, j int) bool {
			return storedRows[i].Row.CreatedAt < storedRows[j].Row.CreatedAt
		})
	} else if sortBy == "updatedat" {
		sort.SliceStable(storedRows, func(i, j int) bool {
			return storedRows[i].Row.UpdatedAt < storedRows[j].Row.UpdatedAt
		})
	}

	rows := make([]Row, 0, len(storedRows))
	for idx, sr := range storedRows {
		if hasFilter {
			cellVal, exists := lookupRowValue(sr.Row.Values, stbl.Columns, filterColKey)
			if !exists || !valuesEqual(cellVal, filterVal) {
				continue
			}
		}
		row := projectRow(stbl, sr.Row, idx, useColNames)
		rows = append(rows, row)
	}

	limit := saasutil.IntQuery(r, "limit", defaultPageLimit, maxRowsLimit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	offset := decodePageToken(q.Get("pageToken"))
	pageSlice, hasMore := saasutil.PaginateSlice(rows, offset, limit)

	baseHref := t.tableHref(docID, stbl.Table.ID) + "/rows"
	resp := map[string]any{
		"items":         pageSlice,
		"href":          buildPageLink(baseHref, q, ""),
		"nextSyncToken": fmt.Sprintf("sync-%d", t.seq),
	}
	if hasMore {
		nextTok := encodePageToken(offset + len(pageSlice))
		resp["nextPageToken"] = nextTok
		resp["nextPageLink"] = buildPageLink(baseHref, q, nextTok)
	}
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleUpsertRows(w http.ResponseWriter, r *http.Request, docID, tableRef string) {
	var req struct {
		Rows       []RowEdit `json:"rows"`
		KeyColumns []string  `json:"keyColumns"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	if len(req.Rows) == 0 {
		writeCodaError(w, http.StatusBadRequest, "rows must be a non-empty array")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	schemaDefined := len(stbl.Columns) > 0
	schemaChanged := false

	resolveOrRegisterColumn := func(colRef string) (string, error) {
		colRef = strings.TrimSpace(colRef)
		if colRef == "" {
			return "", fmt.Errorf("cell column cannot be empty")
		}
		if col, found := findColumn(stbl.Columns, colRef); found {
			return col.ID, nil
		}
		if schemaDefined {
			return "", fmt.Errorf("column %q not found in table %q", colRef, stbl.Table.Name)
		}
		// Table had no pre-defined columns: auto-register columns on first insert.
		colID := saasutil.RandomID("c-", 5)
		newCol := Column{
			ID:     colID,
			Type:   "column",
			Href:   t.columnHref(docID, stbl.Table.ID, colID),
			Name:   colRef,
			Parent: tableToRef(stbl.Table),
			Format: ColumnFormat{Type: "text"},
		}
		if len(stbl.Columns) == 0 {
			newCol.Display = true
			stbl.Table.DisplayColumn = &ColumnReference{
				ID:   newCol.ID,
				Type: "column",
				Href: newCol.Href,
			}
		}
		stbl.Columns = append(stbl.Columns, newCol)
		schemaChanged = true
		return colID, nil
	}

	// Resolve keyColumns first (validating if schema is defined).
	resolvedKeyCols := make([]string, 0, len(req.KeyColumns))
	for _, kc := range req.KeyColumns {
		colID, err := resolveOrRegisterColumn(kc)
		if err != nil {
			writeCodaError(w, http.StatusBadRequest, err.Error())
			return
		}
		resolvedKeyCols = append(resolvedKeyCols, colID)
	}

	// Pre-parse and validate every incoming row before persisting.
	parsedRows := make([]map[string]any, 0, len(req.Rows))
	for _, re := range req.Rows {
		vals := make(map[string]any, len(re.Cells))
		for _, cell := range re.Cells {
			colID, err := resolveOrRegisterColumn(cell.Column)
			if err != nil {
				writeCodaError(w, http.StatusBadRequest, err.Error())
				return
			}
			vals[colID] = cell.Value
		}
		parsedRows = append(parsedRows, vals)
	}

	existingRows, err := t.listStoredRowsLocked(ctx, docID, stbl.Table.ID)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	now := store.NowUTC()
	addedRowIDs := make([]string, 0)
	updatedRowIDs := make([]string, 0)

	for _, incoming := range parsedRows {
		matchedAny := false
		if len(resolvedKeyCols) > 0 {
			for i := range existingRows {
				if rowMatchesKeys(existingRows[i].Row.Values, incoming, resolvedKeyCols) {
					matchedAny = true
					if existingRows[i].Row.Values == nil {
						existingRows[i].Row.Values = map[string]any{}
					}
					for colID, v := range incoming {
						existingRows[i].Row.Values[colID] = v
					}
					existingRows[i].Row.Name = computeRowName(stbl, existingRows[i].Row.Values)
					existingRows[i].Row.UpdatedAt = now
					if err := t.repo.Put(ctx, "row", rowKey(docID, stbl.Table.ID, existingRows[i].Row.ID), existingRows[i]); err != nil {
						writeCodaError(w, http.StatusInternalServerError, err.Error())
						return
					}
					updatedRowIDs = append(updatedRowIDs, existingRows[i].Row.ID)
				}
			}
		}

		if !matchedAny {
			rowID := saasutil.RandomID("i-", 6)
			t.seq++
			newRow := storedRow{
				DocID:   docID,
				TableID: stbl.Table.ID,
				Seq:     t.seq,
				Row: Row{
					ID:          rowID,
					Type:        "row",
					Href:        t.rowHref(docID, stbl.Table.ID, rowID),
					Name:        computeRowName(stbl, incoming),
					BrowserLink: t.rowBrowserLink(docID, stbl.Table.ID, rowID),
					CreatedAt:   now,
					UpdatedAt:   now,
					Values:      incoming,
					Parent:      tableToRef(stbl.Table),
				},
			}
			if err := t.repo.Put(ctx, "row", rowKey(docID, stbl.Table.ID, rowID), newRow); err != nil {
				writeCodaError(w, http.StatusInternalServerError, err.Error())
				return
			}
			existingRows = append(existingRows, newRow)
			addedRowIDs = append(addedRowIDs, rowID)
		}
	}

	if schemaChanged {
		stbl.Table.UpdatedAt = now
		_ = t.repo.Put(ctx, "table", tableKey(docID, stbl.Table.ID), *stbl)
	}
	t.touchDocLocked(ctx, docID, now)

	reqID := t.recordMutationLocked(ctx, "rows.upserted")
	t.dispatchWebhooksLocked(ctx, docID, "rows.upserted", map[string]any{
		"event":         "rows.upserted",
		"requestId":     reqID,
		"docId":         docID,
		"tableId":       stbl.Table.ID,
		"addedRowIds":   addedRowIDs,
		"updatedRowIds": updatedRowIDs,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"requestId":   reqID,
		"addedRowIds": addedRowIDs,
	})
}

func (t *Twin) handleGetRow(w http.ResponseWriter, r *http.Request, docID, tableRef, rowRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	sr, idx, found, err := t.resolveRowLocked(ctx, docID, stbl.Table.ID, rowRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Row %q not found", rowRef))
		return
	}

	useColNames, _ := strconv.ParseBool(strings.TrimSpace(r.URL.Query().Get("useColumnNames")))
	saasutil.WriteJSON(w, http.StatusOK, projectRow(stbl, sr.Row, idx, useColNames))
}

func (t *Twin) handleUpdateRow(w http.ResponseWriter, r *http.Request, docID, tableRef, rowRef string) {
	var req struct {
		Row RowEdit `json:"row"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	if len(req.Row.Cells) == 0 {
		writeCodaError(w, http.StatusBadRequest, "row.cells must be a non-empty array")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	sr, _, found, err := t.resolveRowLocked(ctx, docID, stbl.Table.ID, rowRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Row %q not found", rowRef))
		return
	}

	updates := make(map[string]any, len(req.Row.Cells))
	for _, cell := range req.Row.Cells {
		colRef := strings.TrimSpace(cell.Column)
		if colRef == "" {
			writeCodaError(w, http.StatusBadRequest, "cell column cannot be empty")
			return
		}
		if col, exists := findColumn(stbl.Columns, colRef); exists {
			updates[col.ID] = cell.Value
		} else if len(stbl.Columns) > 0 {
			writeCodaError(w, http.StatusBadRequest, fmt.Sprintf("column %q not found in table %q", colRef, stbl.Table.Name))
			return
		} else {
			updates[colRef] = cell.Value
		}
	}

	if sr.Row.Values == nil {
		sr.Row.Values = map[string]any{}
	}
	for k, v := range updates {
		sr.Row.Values[k] = v
	}
	now := store.NowUTC()
	sr.Row.Name = computeRowName(stbl, sr.Row.Values)
	sr.Row.UpdatedAt = now

	if err := t.repo.Put(ctx, "row", rowKey(docID, stbl.Table.ID, sr.Row.ID), *sr); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.touchDocLocked(ctx, docID, now)

	reqID := t.recordMutationLocked(ctx, "row.updated")
	t.dispatchWebhooksLocked(ctx, docID, "row.updated", map[string]any{
		"event":     "row.updated",
		"requestId": reqID,
		"docId":     docID,
		"tableId":   stbl.Table.ID,
		"rowId":     sr.Row.ID,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"requestId": reqID,
		"id":        sr.Row.ID,
	})
}

func (t *Twin) handleDeleteRow(w http.ResponseWriter, r *http.Request, docID, tableRef, rowRef string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	sr, _, found, err := t.resolveRowLocked(ctx, docID, stbl.Table.ID, rowRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Row %q not found", rowRef))
		return
	}

	if _, err := t.repo.Delete(ctx, "row", rowKey(docID, stbl.Table.ID, sr.Row.ID)); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	t.touchDocLocked(ctx, docID, store.NowUTC())

	reqID := t.recordMutationLocked(ctx, "row.deleted")
	t.dispatchWebhooksLocked(ctx, docID, "row.deleted", map[string]any{
		"event":     "row.deleted",
		"requestId": reqID,
		"docId":     docID,
		"tableId":   stbl.Table.ID,
		"rowId":     sr.Row.ID,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"requestId": reqID,
		"id":        sr.Row.ID,
	})
}

func (t *Twin) handleBatchDeleteRows(w http.ResponseWriter, r *http.Request, docID, tableRef string) {
	var req struct {
		RowIDs []string `json:"rowIds"`
	}
	if err := saasutil.DecodeJSON(r, &req); err != nil {
		writeCodaError(w, http.StatusBadRequest, "Invalid JSON request body")
		return
	}
	if len(req.RowIDs) == 0 {
		writeCodaError(w, http.StatusBadRequest, "rowIds must be a non-empty array")
		return
	}

	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	deleted := make([]string, 0, len(req.RowIDs))
	for _, ref := range req.RowIDs {
		sr, _, found, err := t.resolveRowLocked(ctx, docID, stbl.Table.ID, ref)
		if err != nil {
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			continue
		}
		okDel, err := t.repo.Delete(ctx, "row", rowKey(docID, stbl.Table.ID, sr.Row.ID))
		if err != nil {
			writeCodaError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if okDel {
			deleted = append(deleted, sr.Row.ID)
		}
	}
	t.touchDocLocked(ctx, docID, store.NowUTC())

	reqID := t.recordMutationLocked(ctx, "rows.deleted")
	t.dispatchWebhooksLocked(ctx, docID, "rows.deleted", map[string]any{
		"event":     "rows.deleted",
		"requestId": reqID,
		"docId":     docID,
		"tableId":   stbl.Table.ID,
		"rowIds":    deleted,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"requestId": reqID,
		"rowIds":    deleted,
	})
}

func (t *Twin) handlePushButton(w http.ResponseWriter, r *http.Request, docID, tableRef, rowRef, colRef string, cred saasutil.Credential) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	sr, _, foundRow, err := t.resolveRowLocked(ctx, docID, stbl.Table.ID, rowRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !foundRow {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Row %q not found", rowRef))
		return
	}

	col, foundCol := findColumn(stbl.Columns, colRef)
	if !foundCol {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Column %q not found", colRef))
		return
	}
	if col.Format.Type != "" && !strings.EqualFold(col.Format.Type, "button") {
		writeCodaError(w, http.StatusBadRequest, fmt.Sprintf("Column %q is not a button column (type=%q)", col.Name, col.Format.Type))
		return
	}

	reqID := t.recordMutationLocked(ctx, "button.pushed")
	ev := ButtonEvent{
		ID:         store.NewUUIDv7(),
		RequestID:  reqID,
		DocID:      docID,
		TableID:    stbl.Table.ID,
		RowID:      sr.Row.ID,
		ColumnID:   col.ID,
		ColumnName: col.Name,
		Actor:      credLoginID(cred),
		PushedAt:   store.NowUTC(),
	}
	if err := t.repo.Put(ctx, "button_event", ev.ID, ev); err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.dispatchWebhooksLocked(ctx, docID, "button.pushed", map[string]any{
		"event":      "button.pushed",
		"requestId":  reqID,
		"docId":      docID,
		"tableId":    stbl.Table.ID,
		"rowId":      sr.Row.ID,
		"columnId":   col.ID,
		"columnName": col.Name,
		"actor":      ev.Actor,
		"pushedAt":   ev.PushedAt,
	})
	saasutil.WriteJSON(w, http.StatusAccepted, map[string]any{
		"requestId": reqID,
		"rowId":     sr.Row.ID,
		"columnId":  col.ID,
	})
}

func (t *Twin) handleListButtonEvents(w http.ResponseWriter, r *http.Request, docID, tableRef, rowRef, colRef string) {
	ctx := r.Context()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, err := t.getDocLocked(ctx, docID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Doc %q not found", docID))
			return
		}
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}

	stbl, ok, err := t.resolveTableLocked(ctx, docID, tableRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Table %q not found", tableRef))
		return
	}

	sr, _, foundRow, err := t.resolveRowLocked(ctx, docID, stbl.Table.ID, rowRef)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !foundRow {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Row %q not found", rowRef))
		return
	}

	col, foundCol := findColumn(stbl.Columns, colRef)
	if !foundCol {
		writeCodaError(w, http.StatusNotFound, fmt.Sprintf("Column %q not found", colRef))
		return
	}

	events, err := t.listButtonEventsLocked(ctx, docID, stbl.Table.ID, sr.Row.ID, col.ID)
	if err != nil {
		writeCodaError(w, http.StatusInternalServerError, err.Error())
		return
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"items": events,
	})
}

// --- Storage & Resolution Helpers ---

func (t *Twin) getDocLocked(ctx context.Context, docID string) (Doc, error) {
	var sd storedDoc
	if err := t.repo.Get(ctx, "doc", docID, &sd); err != nil {
		return Doc{}, err
	}
	sd.Doc.Seq = sd.Seq
	return sd.Doc, nil
}

func (t *Twin) listDocsLocked(ctx context.Context) ([]Doc, error) {
	recs, err := t.repo.List(ctx, "doc")
	if err != nil {
		return nil, err
	}
	docs := make([]Doc, 0, len(recs))
	for _, rec := range recs {
		var sd storedDoc
		if err := json.Unmarshal(rec.Payload, &sd); err == nil {
			sd.Doc.Seq = sd.Seq
			docs = append(docs, sd.Doc)
		}
	}
	sort.SliceStable(docs, func(i, j int) bool {
		return docs[i].Seq < docs[j].Seq
	})
	return docs, nil
}

func (t *Twin) touchDocLocked(ctx context.Context, docID, now string) {
	var sd storedDoc
	if err := t.repo.Get(ctx, "doc", docID, &sd); err == nil {
		sd.Doc.UpdatedAt = now
		_ = t.repo.Put(ctx, "doc", docID, sd)
	}
}

func (t *Twin) computeDocSizeLocked(ctx context.Context, docID string) *DocSize {
	pages, _ := t.listStoredPagesLocked(ctx, docID)
	tables, _ := t.listStoredTablesLocked(ctx, docID)
	totalRows := 0
	for _, stbl := range tables {
		if rows, err := t.listStoredRowsLocked(ctx, docID, stbl.Table.ID); err == nil {
			totalRows += len(rows)
		}
	}
	return &DocSize{
		TotalRowCount:     totalRows,
		TableAndViewCount: len(tables),
		PageCount:         len(pages),
		OverAPISizeLimit:  false,
	}
}

func (t *Twin) cloneDocContentsLocked(ctx context.Context, srcDocID, dstDocID, now string) error {
	pages, err := t.listStoredPagesLocked(ctx, srcDocID)
	if err != nil {
		return err
	}
	pageIDMap := make(map[string]string, len(pages))
	for _, sp := range pages {
		pageIDMap[sp.Page.ID] = saasutil.RandomID("canvas-", 6)
	}
	for _, sp := range pages {
		newPageID := pageIDMap[sp.Page.ID]
		newParent := ""
		if sp.ParentPageID != "" {
			newParent = pageIDMap[sp.ParentPageID]
		}
		cp := sp.Page
		cp.ID = newPageID
		cp.Href = t.pageHref(dstDocID, newPageID)
		cp.BrowserLink = t.pageBrowserLink(dstDocID, newPageID)
		cp.CreatedAt = now
		cp.UpdatedAt = now
		t.seq++
		if err := t.repo.Put(ctx, "page", pageKey(dstDocID, newPageID), storedPage{
			DocID:        dstDocID,
			ParentPageID: newParent,
			Seq:          t.seq,
			Page:         cp,
		}); err != nil {
			return err
		}
	}

	tables, err := t.listStoredTablesLocked(ctx, srcDocID)
	if err != nil {
		return err
	}
	for _, stbl := range tables {
		newTableID := saasutil.RandomID("grid-", 6)
		cpTbl := stbl.Table
		cpTbl.ID = newTableID
		cpTbl.Href = t.tableHref(dstDocID, newTableID)
		cpTbl.BrowserLink = t.tableBrowserLink(dstDocID, newTableID)
		cpTbl.CreatedAt = now
		cpTbl.UpdatedAt = now
		if cpTbl.Parent != nil {
			if mappedPageID, ok := pageIDMap[cpTbl.Parent.ID]; ok {
				cpTbl.Parent = &PageReference{
					ID:          mappedPageID,
					Type:        "page",
					Href:        t.pageHref(dstDocID, mappedPageID),
					BrowserLink: t.pageBrowserLink(dstDocID, mappedPageID),
					Name:        cpTbl.Parent.Name,
				}
			}
		}
		tblRef := tableToRef(cpTbl)
		cpCols := make([]Column, len(stbl.Columns))
		for i, c := range stbl.Columns {
			c.Href = t.columnHref(dstDocID, newTableID, c.ID)
			c.Parent = tblRef
			cpCols[i] = c
		}
		if cpTbl.DisplayColumn != nil {
			cpTbl.DisplayColumn = &ColumnReference{
				ID:   cpTbl.DisplayColumn.ID,
				Type: "column",
				Href: t.columnHref(dstDocID, newTableID, cpTbl.DisplayColumn.ID),
			}
		}
		t.seq++
		newStbl := storedTable{
			DocID:   dstDocID,
			Seq:     t.seq,
			Table:   cpTbl,
			Columns: cpCols,
		}
		if err := t.repo.Put(ctx, "table", tableKey(dstDocID, newTableID), newStbl); err != nil {
			return err
		}

		rows, err := t.listStoredRowsLocked(ctx, srcDocID, stbl.Table.ID)
		if err != nil {
			return err
		}
		for _, sr := range rows {
			newRowID := saasutil.RandomID("i-", 6)
			vals := make(map[string]any, len(sr.Row.Values))
			for k, v := range sr.Row.Values {
				vals[k] = v
			}
			cpRow := sr.Row
			cpRow.ID = newRowID
			cpRow.Href = t.rowHref(dstDocID, newTableID, newRowID)
			cpRow.BrowserLink = t.rowBrowserLink(dstDocID, newTableID, newRowID)
			cpRow.CreatedAt = now
			cpRow.UpdatedAt = now
			cpRow.Values = vals
			cpRow.Parent = tblRef
			t.seq++
			if err := t.repo.Put(ctx, "row", rowKey(dstDocID, newTableID, newRowID), storedRow{
				DocID:   dstDocID,
				TableID: newTableID,
				Seq:     t.seq,
				Row:     cpRow,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *Twin) listStoredPagesLocked(ctx context.Context, docID string) ([]storedPage, error) {
	recs, err := t.repo.List(ctx, "page")
	if err != nil {
		return nil, err
	}
	out := make([]storedPage, 0)
	for _, rec := range recs {
		var sp storedPage
		if err := json.Unmarshal(rec.Payload, &sp); err == nil && sp.DocID == docID {
			out = append(out, sp)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Seq < out[j].Seq
	})
	return out, nil
}

func (t *Twin) resolvePageLocked(ctx context.Context, docID, pageRef string) (*storedPage, bool, error) {
	pages, err := t.listStoredPagesLocked(ctx, docID)
	if err != nil {
		return nil, false, err
	}
	for i := range pages {
		if pages[i].Page.ID == pageRef {
			cp := pages[i]
			return &cp, true, nil
		}
	}
	for i := range pages {
		if pages[i].Page.Name == pageRef {
			cp := pages[i]
			return &cp, true, nil
		}
	}
	for i := range pages {
		if strings.EqualFold(pages[i].Page.Name, pageRef) {
			cp := pages[i]
			return &cp, true, nil
		}
	}
	return nil, false, nil
}

func (t *Twin) listStoredTablesLocked(ctx context.Context, docID string) ([]storedTable, error) {
	recs, err := t.repo.List(ctx, "table")
	if err != nil {
		return nil, err
	}
	out := make([]storedTable, 0)
	for _, rec := range recs {
		var stbl storedTable
		if err := json.Unmarshal(rec.Payload, &stbl); err == nil && stbl.DocID == docID {
			out = append(out, stbl)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Seq < out[j].Seq
	})
	return out, nil
}

func (t *Twin) resolveTableLocked(ctx context.Context, docID, tableRef string) (*storedTable, bool, error) {
	tables, err := t.listStoredTablesLocked(ctx, docID)
	if err != nil {
		return nil, false, err
	}
	for i := range tables {
		if tables[i].Table.ID == tableRef {
			cp := tables[i]
			return &cp, true, nil
		}
	}
	for i := range tables {
		if tables[i].Table.Name == tableRef {
			cp := tables[i]
			return &cp, true, nil
		}
	}
	for i := range tables {
		if strings.EqualFold(tables[i].Table.Name, tableRef) {
			cp := tables[i]
			return &cp, true, nil
		}
	}
	return nil, false, nil
}

func (t *Twin) listStoredRowsLocked(ctx context.Context, docID, tableID string) ([]storedRow, error) {
	recs, err := t.repo.List(ctx, "row")
	if err != nil {
		return nil, err
	}
	out := make([]storedRow, 0)
	for _, rec := range recs {
		var sr storedRow
		if err := json.Unmarshal(rec.Payload, &sr); err == nil && sr.DocID == docID && sr.TableID == tableID {
			out = append(out, sr)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Seq < out[j].Seq
	})
	return out, nil
}

func (t *Twin) resolveRowLocked(ctx context.Context, docID, tableID, rowRef string) (*storedRow, int, bool, error) {
	rows, err := t.listStoredRowsLocked(ctx, docID, tableID)
	if err != nil {
		return nil, -1, false, err
	}
	for i := range rows {
		if rows[i].Row.ID == rowRef {
			cp := rows[i]
			return &cp, i, true, nil
		}
	}
	for i := range rows {
		if rows[i].Row.Name == rowRef {
			cp := rows[i]
			return &cp, i, true, nil
		}
	}
	for i := range rows {
		if strings.EqualFold(rows[i].Row.Name, rowRef) {
			cp := rows[i]
			return &cp, i, true, nil
		}
	}
	return nil, -1, false, nil
}

func (t *Twin) listButtonEventsLocked(ctx context.Context, docID, tableID, rowID, colID string) ([]ButtonEvent, error) {
	recs, err := t.repo.List(ctx, "button_event")
	if err != nil {
		return nil, err
	}
	out := make([]ButtonEvent, 0, len(recs))
	for _, rec := range recs {
		var ev ButtonEvent
		if err := json.Unmarshal(rec.Payload, &ev); err != nil {
			continue
		}
		if docID != "" && ev.DocID != docID {
			continue
		}
		if tableID != "" && ev.TableID != tableID {
			continue
		}
		if rowID != "" && ev.RowID != rowID {
			continue
		}
		if colID != "" && ev.ColumnID != colID {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (t *Twin) recordMutationLocked(ctx context.Context, action string) string {
	reqID := saasutil.RandomID("req-", 8)
	_ = t.repo.Put(ctx, "mutation", reqID, mutationRecord{
		RequestID: reqID,
		Completed: true,
		Action:    action,
		CreatedAt: store.NowUTC(),
	})
	return reqID
}

func (t *Twin) dispatchWebhooksLocked(ctx context.Context, docID, event string, payload map[string]any) {
	recs, err := t.repo.List(ctx, "webhook")
	if err != nil || len(recs) == 0 {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	for _, rec := range recs {
		var wh Webhook
		if err := json.Unmarshal(rec.Payload, &wh); err != nil {
			continue
		}
		if !wh.Active || wh.URL == "" {
			continue
		}
		if wh.DocID != "" && wh.DocID != docID {
			continue
		}
		if !webhookMatchesEvent(wh.Events, event) {
			continue
		}
		headers := map[string]string{
			"X-Coda-Event": event,
		}
		if wh.Secret != "" {
			headers["X-Coda-Signature"] = "sha256=" + saasutil.HMACSHA256Hex(wh.Secret, body)
		}
		t.webhooks.DispatchAsync(wh.ID, event, wh.URL, body, headers)
	}
}

// --- URL, Projection & Utility Helpers ---

func (t *Twin) baseURL() string {
	return "https://coda." + t.tld
}

func (t *Twin) baseAPIURL() string {
	return t.baseURL() + "/apis/v1"
}

func (t *Twin) docHref(docID string) string {
	return t.baseAPIURL() + "/docs/" + url.PathEscape(docID)
}

func (t *Twin) docBrowserLink(docID string) string {
	return t.baseURL() + "/d/_d" + url.PathEscape(docID)
}

func (t *Twin) pageHref(docID, pageID string) string {
	return t.docHref(docID) + "/pages/" + url.PathEscape(pageID)
}

func (t *Twin) pageBrowserLink(docID, pageID string) string {
	return t.docBrowserLink(docID) + "/_su" + url.PathEscape(pageID)
}

func (t *Twin) tableHref(docID, tableID string) string {
	return t.docHref(docID) + "/tables/" + url.PathEscape(tableID)
}

func (t *Twin) tableBrowserLink(docID, tableID string) string {
	return t.docBrowserLink(docID) + "#_tu" + url.PathEscape(tableID)
}

func (t *Twin) columnHref(docID, tableID, colID string) string {
	return t.tableHref(docID, tableID) + "/columns/" + url.PathEscape(colID)
}

func (t *Twin) rowHref(docID, tableID, rowID string) string {
	return t.tableHref(docID, tableID) + "/rows/" + url.PathEscape(rowID)
}

func (t *Twin) rowBrowserLink(docID, tableID, rowID string) string {
	return t.tableBrowserLink(docID, tableID) + "/_ru" + url.PathEscape(rowID)
}

func (t *Twin) workspaceRef(wsID, orgID string) WorkspaceReference {
	return WorkspaceReference{
		ID:             wsID,
		Type:           "workspace",
		OrganizationID: orgID,
		BrowserLink:    t.baseURL() + "/workspaces/" + url.PathEscape(wsID),
	}
}

func (t *Twin) folderRef(flID, name string) FolderReference {
	return FolderReference{
		ID:          flID,
		Type:        "folder",
		Name:        name,
		BrowserLink: t.baseURL() + "/folders/" + url.PathEscape(flID),
	}
}

func pageKey(docID, pageID string) string          { return docID + ":" + pageID }
func tableKey(docID, tableID string) string        { return docID + ":" + tableID }
func rowKey(docID, tableID, rowID string) string   { return docID + ":" + tableID + ":" + rowID }

func pageToRef(p Page) PageReference {
	return PageReference{
		ID:          p.ID,
		Type:        "page",
		Href:        p.Href,
		BrowserLink: p.BrowserLink,
		Name:        p.Name,
	}
}

func tableToRef(tbl Table) *TableReference {
	return &TableReference{
		ID:          tbl.ID,
		Type:        "table",
		TableType:   tbl.TableType,
		Href:        tbl.Href,
		BrowserLink: tbl.BrowserLink,
		Name:        tbl.Name,
		Parent:      tbl.Parent,
	}
}

func hydratePages(stored []storedPage) []Page {
	byID := make(map[string]Page, len(stored))
	childrenByParent := make(map[string][]PageReference)
	for _, sp := range stored {
		p := sp.Page
		p.Children = []PageReference{}
		byID[p.ID] = p
	}
	for _, sp := range stored {
		if sp.ParentPageID != "" {
			if _, ok := byID[sp.ParentPageID]; ok {
				childrenByParent[sp.ParentPageID] = append(childrenByParent[sp.ParentPageID], pageToRef(sp.Page))
			}
		}
	}
	out := make([]Page, 0, len(stored))
	for _, sp := range stored {
		p := byID[sp.Page.ID]
		if sp.ParentPageID != "" {
			if parent, ok := byID[sp.ParentPageID]; ok {
				ref := pageToRef(parent)
				p.Parent = &ref
				if parent.IsHidden {
					p.IsEffectivelyHidden = true
				}
			}
		}
		if kids, ok := childrenByParent[p.ID]; ok {
			p.Children = kids
		} else {
			p.Children = []PageReference{}
		}
		out = append(out, p)
	}
	return out
}

func assignDisplayColumn(tbl *Table, cols []Column, preferred string) {
	if len(cols) == 0 {
		return
	}
	displayIdx := -1
	if preferred != "" {
		for i := range cols {
			if cols[i].ID == preferred || strings.EqualFold(cols[i].Name, preferred) {
				displayIdx = i
				break
			}
		}
	}
	if displayIdx < 0 {
		for i := range cols {
			if cols[i].Display {
				displayIdx = i
				break
			}
		}
	}
	if displayIdx < 0 {
		displayIdx = 0
	}
	for i := range cols {
		cols[i].Display = (i == displayIdx)
	}
	tbl.DisplayColumn = &ColumnReference{
		ID:   cols[displayIdx].ID,
		Type: "column",
		Href: cols[displayIdx].Href,
	}
}

func findColumn(cols []Column, ref string) (Column, bool) {
	for _, c := range cols {
		if c.ID == ref {
			return c, true
		}
	}
	for _, c := range cols {
		if c.Name == ref {
			return c, true
		}
	}
	for _, c := range cols {
		if strings.EqualFold(c.Name, ref) {
			return c, true
		}
	}
	return Column{}, false
}

func resolveColumnIDOrKeep(cols []Column, ref string) string {
	if col, ok := findColumn(cols, ref); ok {
		return col.ID
	}
	return ref
}

func computeRowName(stbl *storedTable, vals map[string]any) string {
	if stbl != nil && stbl.Table.DisplayColumn != nil {
		if v, ok := vals[stbl.Table.DisplayColumn.ID]; ok && v != nil {
			return stringifyValue(v)
		}
		if col, ok := findColumn(stbl.Columns, stbl.Table.DisplayColumn.ID); ok {
			if v, ok := vals[col.Name]; ok && v != nil {
				return stringifyValue(v)
			}
		}
	}
	if stbl != nil && len(stbl.Columns) > 0 {
		if v, ok := vals[stbl.Columns[0].ID]; ok && v != nil {
			return stringifyValue(v)
		}
	}
	return ""
}

func projectRow(stbl *storedTable, r Row, index int, useColumnNames bool) Row {
	out := r
	out.Index = index
	out.Parent = tableToRef(stbl.Table)
	projected := make(map[string]any, len(stbl.Columns)+len(r.Values))

	idToName := make(map[string]string, len(stbl.Columns))
	for _, c := range stbl.Columns {
		idToName[c.ID] = c.Name
		key := c.ID
		if useColumnNames {
			key = c.Name
		}
		if v, ok := r.Values[c.ID]; ok {
			projected[key] = v
		} else if v, ok := r.Values[c.Name]; ok {
			projected[key] = v
		} else {
			projected[key] = ""
		}
	}
	for k, v := range r.Values {
		if name, ok := idToName[k]; ok {
			if useColumnNames {
				projected[name] = v
			} else {
				projected[k] = v
			}
			continue
		}
		if _, already := projected[k]; !already {
			projected[k] = v
		}
	}
	out.Values = projected
	return out
}

func lookupRowValue(vals map[string]any, cols []Column, key string) (any, bool) {
	if v, ok := vals[key]; ok {
		return v, true
	}
	if col, ok := findColumn(cols, key); ok {
		if v, ok := vals[col.ID]; ok {
			return v, true
		}
		if v, ok := vals[col.Name]; ok {
			return v, true
		}
	}
	return nil, false
}

func rowMatchesKeys(existing, incoming map[string]any, keyCols []string) bool {
	for _, colID := range keyCols {
		incVal, incOK := incoming[colID]
		exVal, exOK := existing[colID]
		if !incOK || !exOK {
			return false
		}
		if !valuesEqual(exVal, incVal) {
			return false
		}
	}
	return true
}

func valuesEqual(a, b any) bool {
	return stringifyValue(a) == stringifyValue(b)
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
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case map[string]any:
		if name, ok := x["name"].(string); ok {
			return name
		}
		b, _ := json.Marshal(x)
		return string(b)
	default:
		return fmt.Sprint(x)
	}
}

// parseCodaRowQuery parses Coda's query=<columnIdOrName>:<value> syntax,
// respecting optional single or double quotes around either side.
func parseCodaRowQuery(raw string) (col, val string, ok bool) {
	inQuote := byte(0)
	splitIdx := -1
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(raw) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == ':' {
			splitIdx = i
			break
		}
	}
	if splitIdx <= 0 {
		return "", "", false
	}
	col = unquoteCodaToken(strings.TrimSpace(raw[:splitIdx]))
	val = unquoteCodaToken(strings.TrimSpace(raw[splitIdx+1:]))
	if col == "" {
		return "", "", false
	}
	return col, val, true
}

func unquoteCodaToken(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		if uq, err := strconv.Unquote(s); err == nil {
			return uq
		}
		return s[1 : len(s)-1]
	}
	return s
}

func splitPathSegments(u *url.URL) []string {
	escaped := strings.Trim(u.EscapedPath(), "/")
	if escaped == "" {
		return nil
	}
	rawParts := strings.Split(escaped, "/")
	out := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p == "" {
			continue
		}
		if dec, err := url.PathUnescape(p); err == nil {
			out = append(out, dec)
		} else {
			out = append(out, p)
		}
	}
	return out
}

func encodePageToken(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("off:" + strconv.Itoa(offset)))
}

func decodePageToken(tok string) int {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		if n, err2 := strconv.Atoi(tok); err2 == nil && n >= 0 {
			return n
		}
		return 0
	}
	s := strings.TrimPrefix(string(raw), "off:")
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func buildPageLink(base string, q url.Values, nextToken string) string {
	cp := url.Values{}
	for k, vals := range q {
		cp[k] = append([]string(nil), vals...)
	}
	if nextToken != "" {
		cp.Set("pageToken", nextToken)
	}
	enc := cp.Encode()
	if enc == "" {
		return base
	}
	return base + "?" + enc
}

func credLoginID(cred saasutil.Credential) string {
	if cred.Email != "" {
		return cred.Email
	}
	if cred.Metadata != nil && cred.Metadata["loginId"] != "" {
		return cred.Metadata["loginId"]
	}
	return DefaultUserLoginID
}

func credDisplayName(cred saasutil.Credential) string {
	if cred.Owner != "" {
		return cred.Owner
	}
	return DefaultUserName
}

func credWorkspaceID(cred saasutil.Credential) string {
	if cred.TenantID != "" {
		return cred.TenantID
	}
	if cred.Metadata != nil && cred.Metadata["workspaceId"] != "" {
		return cred.Metadata["workspaceId"]
	}
	return DefaultWorkspaceID
}

func webhookMatchesEvent(events []string, target string) bool {
	for _, ev := range events {
		if ev == "*" || strings.EqualFold(ev, target) {
			return true
		}
	}
	return false
}

func structToMap(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m == nil {
		m = map[string]any{}
	}
	return m
}
