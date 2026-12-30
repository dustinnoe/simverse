package salesforce

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"net/http"
	"sort"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

const (
	base62Alphabet   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	checksumAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
)

// FieldDescribe models a field entry in Salesforce's sObject describe response.
type FieldDescribe struct {
	Name           string   `json:"name" yaml:"name"`
	Label          string   `json:"label" yaml:"label"`
	Type           string   `json:"type" yaml:"type"`
	Length         int      `json:"length,omitempty" yaml:"length,omitempty"`
	Nillable       bool     `json:"nillable" yaml:"nillable"`
	Createable     bool     `json:"createable" yaml:"createable"`
	Updateable     bool     `json:"updateable" yaml:"updateable"`
	ExternalID     bool     `json:"externalId" yaml:"externalId"`
	IDLookup       bool     `json:"idLookup" yaml:"idLookup"`
	Custom         bool     `json:"custom" yaml:"custom"`
	PicklistValues []string `json:"picklistValues,omitempty" yaml:"picklistValues,omitempty"`
}

// CustomObjectDef defines optional metadata for seeded custom *__c sObjects.
type CustomObjectDef struct {
	Name        string          `json:"name" yaml:"name"`
	Label       string          `json:"label" yaml:"label"`
	LabelPlural string          `json:"label_plural" yaml:"label_plural"`
	KeyPrefix   string          `json:"key_prefix,omitempty" yaml:"key_prefix,omitempty"`
	Fields      []FieldDescribe `json:"fields,omitempty" yaml:"fields,omitempty"`
}

// SObjectSchema holds metadata and required-field rules for an sObject type.
type SObjectSchema struct {
	Name           string
	Label          string
	LabelPlural    string
	KeyPrefix      string
	Custom         bool
	RequiredFields []string
	Fields         []FieldDescribe
}

// SObjectRecord is the stored representation of a single Salesforce sObject record.
type SObjectRecord struct {
	Type   string         `json:"type"`
	ID     string         `json:"id"`
	Fields map[string]any `json:"fields"`
}

func standardSchemas() []SObjectSchema {
	systemFields := []FieldDescribe{
		{Name: "Id", Label: "Record ID", Type: "id", Length: 18, Nillable: false, Createable: false, Updateable: false, IDLookup: true},
		{Name: "OwnerId", Label: "Owner ID", Type: "reference", Length: 18, Nillable: false, Createable: true, Updateable: true},
		{Name: "IsDeleted", Label: "Deleted", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
		{Name: "CreatedDate", Label: "Created Date", Type: "datetime", Nillable: false, Createable: false, Updateable: false},
		{Name: "LastModifiedDate", Label: "Last Modified Date", Type: "datetime", Nillable: false, Createable: false, Updateable: false},
		{Name: "SystemModstamp", Label: "System Modstamp", Type: "datetime", Nillable: false, Createable: false, Updateable: false},
		{Name: "External_Id__c", Label: "External ID", Type: "string", Length: 255, Nillable: true, Createable: true, Updateable: true, ExternalID: true, IDLookup: true, Custom: true},
	}

	withSystem := func(extra ...FieldDescribe) []FieldDescribe {
		out := make([]FieldDescribe, 0, len(systemFields)+len(extra))
		out = append(out, systemFields...)
		out = append(out, extra...)
		return out
	}

	return []SObjectSchema{
		{
			Name:           "Account",
			Label:          "Account",
			LabelPlural:    "Accounts",
			KeyPrefix:      "001",
			RequiredFields: []string{"Name"},
			Fields: withSystem(
				FieldDescribe{Name: "Name", Label: "Account Name", Type: "string", Length: 255, Nillable: false, Createable: true, Updateable: true, IDLookup: true},
				FieldDescribe{Name: "Type", Label: "Account Type", Type: "picklist", Nillable: true, Createable: true, Updateable: true, PicklistValues: []string{"Prospect", "Customer - Direct", "Customer - Channel", "Partner", "Other"}},
				FieldDescribe{Name: "Industry", Label: "Industry", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Phone", Label: "Account Phone", Type: "phone", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Website", Label: "Website", Type: "url", Length: 255, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "BillingStreet", Label: "Billing Street", Type: "textarea", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "BillingCity", Label: "Billing City", Type: "string", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "BillingState", Label: "Billing State/Province", Type: "string", Length: 80, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "BillingPostalCode", Label: "Billing Zip/Postal Code", Type: "string", Length: 20, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "BillingCountry", Label: "Billing Country", Type: "string", Length: 80, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "AnnualRevenue", Label: "Annual Revenue", Type: "currency", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "NumberOfEmployees", Label: "Employees", Type: "int", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Description", Label: "Account Description", Type: "textarea", Nillable: true, Createable: true, Updateable: true},
			),
		},
		{
			Name:           "Contact",
			Label:          "Contact",
			LabelPlural:    "Contacts",
			KeyPrefix:      "003",
			RequiredFields: []string{"LastName"},
			Fields: withSystem(
				FieldDescribe{Name: "AccountId", Label: "Account ID", Type: "reference", Length: 18, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "FirstName", Label: "First Name", Type: "string", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "LastName", Label: "Last Name", Type: "string", Length: 80, Nillable: false, Createable: true, Updateable: true},
				FieldDescribe{Name: "Name", Label: "Full Name", Type: "string", Length: 121, Nillable: false, Createable: false, Updateable: false},
				FieldDescribe{Name: "Email", Label: "Email", Type: "email", Length: 80, Nillable: true, Createable: true, Updateable: true, IDLookup: true},
				FieldDescribe{Name: "Phone", Label: "Business Phone", Type: "phone", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Title", Label: "Title", Type: "string", Length: 128, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Department", Label: "Department", Type: "string", Length: 80, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "MailingCity", Label: "Mailing City", Type: "string", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "MailingCountry", Label: "Mailing Country", Type: "string", Length: 80, Nillable: true, Createable: true, Updateable: true},
			),
		},
		{
			Name:           "Lead",
			Label:          "Lead",
			LabelPlural:    "Leads",
			KeyPrefix:      "00Q",
			RequiredFields: []string{"LastName", "Company"},
			Fields: withSystem(
				FieldDescribe{Name: "FirstName", Label: "First Name", Type: "string", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "LastName", Label: "Last Name", Type: "string", Length: 80, Nillable: false, Createable: true, Updateable: true},
				FieldDescribe{Name: "Name", Label: "Full Name", Type: "string", Length: 121, Nillable: false, Createable: false, Updateable: false},
				FieldDescribe{Name: "Company", Label: "Company", Type: "string", Length: 255, Nillable: false, Createable: true, Updateable: true},
				FieldDescribe{Name: "Email", Label: "Email", Type: "email", Length: 80, Nillable: true, Createable: true, Updateable: true, IDLookup: true},
				FieldDescribe{Name: "Phone", Label: "Phone", Type: "phone", Length: 40, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Title", Label: "Title", Type: "string", Length: 128, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Status", Label: "Status", Type: "picklist", Nillable: false, Createable: true, Updateable: true, PicklistValues: []string{"Open - Not Contacted", "Working - Contacted", "Closed - Converted", "Closed - Not Converted"}},
				FieldDescribe{Name: "LeadSource", Label: "Lead Source", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Industry", Label: "Industry", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Rating", Label: "Rating", Type: "picklist", Nillable: true, Createable: true, Updateable: true, PicklistValues: []string{"Hot", "Warm", "Cold"}},
				FieldDescribe{Name: "IsConverted", Label: "Converted", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
			),
		},
		{
			Name:           "Opportunity",
			Label:          "Opportunity",
			LabelPlural:    "Opportunities",
			KeyPrefix:      "006",
			RequiredFields: []string{"Name", "StageName", "CloseDate"},
			Fields: withSystem(
				FieldDescribe{Name: "AccountId", Label: "Account ID", Type: "reference", Length: 18, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Name", Label: "Name", Type: "string", Length: 120, Nillable: false, Createable: true, Updateable: true},
				FieldDescribe{Name: "StageName", Label: "Stage", Type: "picklist", Nillable: false, Createable: true, Updateable: true, PicklistValues: []string{"Prospecting", "Qualification", "Needs Analysis", "Proposal/Price Quote", "Negotiation/Review", "Closed Won", "Closed Lost"}},
				FieldDescribe{Name: "CloseDate", Label: "Close Date", Type: "date", Nillable: false, Createable: true, Updateable: true},
				FieldDescribe{Name: "Amount", Label: "Amount", Type: "currency", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Probability", Label: "Probability (%)", Type: "percent", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Type", Label: "Opportunity Type", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "LeadSource", Label: "Lead Source", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Description", Label: "Description", Type: "textarea", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "IsClosed", Label: "Closed", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
				FieldDescribe{Name: "IsWon", Label: "Won", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
			),
		},
		{
			Name:        "Case",
			Label:       "Case",
			LabelPlural: "Cases",
			KeyPrefix:   "500",
			Fields: withSystem(
				FieldDescribe{Name: "CaseNumber", Label: "Case Number", Type: "string", Length: 30, Nillable: false, Createable: false, Updateable: false, IDLookup: true},
				FieldDescribe{Name: "AccountId", Label: "Account ID", Type: "reference", Length: 18, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "ContactId", Label: "Contact ID", Type: "reference", Length: 18, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Subject", Label: "Subject", Type: "string", Length: 255, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Description", Label: "Description", Type: "textarea", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Status", Label: "Status", Type: "picklist", Nillable: false, Createable: true, Updateable: true, PicklistValues: []string{"New", "Working", "Escalated", "Closed"}},
				FieldDescribe{Name: "Origin", Label: "Case Origin", Type: "picklist", Nillable: true, Createable: true, Updateable: true, PicklistValues: []string{"Phone", "Email", "Web"}},
				FieldDescribe{Name: "Priority", Label: "Priority", Type: "picklist", Nillable: true, Createable: true, Updateable: true, PicklistValues: []string{"High", "Medium", "Low"}},
				FieldDescribe{Name: "Reason", Label: "Case Reason", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Type", Label: "Case Type", Type: "picklist", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "IsClosed", Label: "Closed", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
			),
		},
		{
			Name:        "Task",
			Label:       "Task",
			LabelPlural: "Tasks",
			KeyPrefix:   "00T",
			Fields: withSystem(
				FieldDescribe{Name: "Subject", Label: "Subject", Type: "combobox", Length: 255, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Description", Label: "Description", Type: "textarea", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "Status", Label: "Status", Type: "picklist", Nillable: false, Createable: true, Updateable: true, PicklistValues: []string{"Not Started", "In Progress", "Completed", "Waiting on someone else", "Deferred"}},
				FieldDescribe{Name: "Priority", Label: "Priority", Type: "picklist", Nillable: false, Createable: true, Updateable: true, PicklistValues: []string{"High", "Normal", "Low"}},
				FieldDescribe{Name: "ActivityDate", Label: "Due Date Only", Type: "date", Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "WhoId", Label: "Name ID", Type: "reference", Length: 18, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "WhatId", Label: "Related To ID", Type: "reference", Length: 18, Nillable: true, Createable: true, Updateable: true},
				FieldDescribe{Name: "IsClosed", Label: "Closed", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
			),
		},
	}
}

func findStandardSchema(objType string) (SObjectSchema, bool) {
	for _, s := range standardSchemas() {
		if strings.EqualFold(s.Name, objType) {
			return s, true
		}
	}
	return SObjectSchema{}, false
}

// keyPrefixForType returns the 3-character Salesforce key prefix for a standard or custom sObject.
func keyPrefixForType(objType string) string {
	if s, ok := findStandardSchema(objType); ok {
		return s.KeyPrefix
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(objType)))
	sum := h.Sum32()
	c1 := base62Alphabet[int(sum%62)]
	c2 := base62Alphabet[int((sum/62)%62)]
	return "a" + string([]byte{c1, c2})
}

// GenerateSalesforceID produces a realistic 18-character Salesforce ID with the given
// 3-character key prefix and an authentic 3-character Salesforce uppercase-bitmask checksum.
func GenerateSalesforceID(prefix string) string {
	if len(prefix) != 3 {
		prefix = "a00"
	}
	// 3-char prefix + 4-char pod/zeros + 8 random base62 chars = 15-char ID.
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	var b strings.Builder
	b.Grow(18)
	b.WriteString(prefix)
	b.WriteString("0000")
	for _, v := range buf {
		b.WriteByte(base62Alphabet[int(v)%len(base62Alphabet)])
	}
	id15 := b.String()
	return To18CharID(id15)
}

// To18CharID computes Salesforce's standard 3-character case-insensitivity checksum suffix
// for a 15-character ID. If id is already 18 characters, it is returned unchanged.
func To18CharID(id string) string {
	if len(id) != 15 {
		return id
	}
	var suffix [3]byte
	for chunk := 0; chunk < 3; chunk++ {
		flags := 0
		for j := 0; j < 5; j++ {
			ch := id[chunk*5+j]
			if ch >= 'A' && ch <= 'Z' {
				flags |= 1 << j
			}
		}
		suffix[chunk] = checksumAlphabet[flags]
	}
	return id + string(suffix[:])
}

func isCustomObjectName(name string) bool {
	return len(name) > 3 && strings.HasSuffix(strings.ToLower(name), "__c")
}

func sobjectStorageKey(canonType, id string) string {
	return strings.ToLower(canonType) + ":" + id
}

func (t *Twin) resolveObjectTypeLocked(ctx context.Context, rawType string, registerIfCustom bool) (string, bool) {
	rawType = strings.TrimSpace(rawType)
	if rawType == "" {
		return "", false
	}
	if s, ok := findStandardSchema(rawType); ok {
		return s.Name, true
	}
	var def CustomObjectDef
	if err := t.repo.Get(ctx, kindCustomObject, strings.ToLower(rawType), &def); err == nil && def.Name != "" {
		return def.Name, true
	}
	if isCustomObjectName(rawType) {
		if registerIfCustom {
			label := strings.TrimSuffix(rawType, "__c")
			label = strings.TrimSuffix(label, "__C")
			def = CustomObjectDef{
				Name:        rawType,
				Label:       strings.ReplaceAll(label, "_", " "),
				LabelPlural: strings.ReplaceAll(label, "_", " ") + "s",
				KeyPrefix:   keyPrefixForType(rawType),
			}
			_ = t.repo.Put(ctx, kindCustomObject, strings.ToLower(rawType), def)
		}
		return rawType, true
	}
	return "", false
}

func (t *Twin) schemaForTypeLocked(ctx context.Context, canonType string) SObjectSchema {
	if s, ok := findStandardSchema(canonType); ok {
		return s
	}
	var def CustomObjectDef
	_ = t.repo.Get(ctx, kindCustomObject, strings.ToLower(canonType), &def)
	name := canonType
	if def.Name != "" {
		name = def.Name
	}
	label := def.Label
	if label == "" {
		label = strings.ReplaceAll(strings.TrimSuffix(name, "__c"), "_", " ")
	}
	plural := def.LabelPlural
	if plural == "" {
		plural = label + "s"
	}
	prefix := def.KeyPrefix
	if prefix == "" {
		prefix = keyPrefixForType(name)
	}
	fields := []FieldDescribe{
		{Name: "Id", Label: "Record ID", Type: "id", Length: 18, Nillable: false, Createable: false, Updateable: false, IDLookup: true},
		{Name: "Name", Label: label + " Name", Type: "string", Length: 80, Nillable: true, Createable: true, Updateable: true, IDLookup: true},
		{Name: "OwnerId", Label: "Owner ID", Type: "reference", Length: 18, Nillable: false, Createable: true, Updateable: true},
		{Name: "IsDeleted", Label: "Deleted", Type: "boolean", Nillable: false, Createable: false, Updateable: false},
		{Name: "CreatedDate", Label: "Created Date", Type: "datetime", Nillable: false, Createable: false, Updateable: false},
		{Name: "LastModifiedDate", Label: "Last Modified Date", Type: "datetime", Nillable: false, Createable: false, Updateable: false},
		{Name: "SystemModstamp", Label: "System Modstamp", Type: "datetime", Nillable: false, Createable: false, Updateable: false},
		{Name: "External_Id__c", Label: "External ID", Type: "string", Length: 255, Nillable: true, Createable: true, Updateable: true, ExternalID: true, IDLookup: true, Custom: true},
	}
	seen := make(map[string]bool, len(fields))
	for _, f := range fields {
		seen[strings.ToLower(f.Name)] = true
	}
	for _, cf := range def.Fields {
		if !seen[strings.ToLower(cf.Name)] {
			seen[strings.ToLower(cf.Name)] = true
			fields = append(fields, cf)
		}
	}
	return SObjectSchema{
		Name:        name,
		Label:       label,
		LabelPlural: plural,
		KeyPrefix:   prefix,
		Custom:      true,
		Fields:      fields,
	}
}

func (t *Twin) listSchemasLocked(ctx context.Context) []SObjectSchema {
	schemas := standardSchemas()
	recs, err := t.repo.List(ctx, kindCustomObject)
	if err == nil {
		for _, rec := range recs {
			var def CustomObjectDef
			if err := json.Unmarshal(rec.Payload, &def); err == nil && def.Name != "" {
				schemas = append(schemas, t.schemaForTypeLocked(ctx, def.Name))
			}
		}
	}
	return schemas
}

func (t *Twin) listRecordsByTypeLocked(ctx context.Context, canonType string) ([]SObjectRecord, error) {
	recs, err := t.repo.List(ctx, kindSObject)
	if err != nil {
		return nil, err
	}
	out := make([]SObjectRecord, 0)
	for _, rec := range recs {
		var obj SObjectRecord
		if err := json.Unmarshal(rec.Payload, &obj); err != nil {
			continue
		}
		if strings.EqualFold(obj.Type, canonType) {
			out = append(out, obj)
		}
	}
	return out, nil
}

func (t *Twin) getRecordLocked(ctx context.Context, canonType, id string) (SObjectRecord, bool, error) {
	var obj SObjectRecord
	err := t.repo.Get(ctx, kindSObject, sobjectStorageKey(canonType, id), &obj)
	if err == nil {
		return obj, true, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return SObjectRecord{}, false, err
	}
	// Support 15-character Salesforce ID lookup by expanding via checksum.
	if len(id) == 15 {
		id18 := To18CharID(id)
		if err := t.repo.Get(ctx, kindSObject, sobjectStorageKey(canonType, id18), &obj); err == nil {
			return obj, true, nil
		}
	}
	return SObjectRecord{}, false, nil
}

func (t *Twin) nextCounterLocked(ctx context.Context, counterName string, start int) int {
	var cur int
	if err := t.repo.Get(ctx, kindCounter, counterName, &cur); err != nil {
		cur = start
	} else {
		cur++
	}
	_ = t.repo.Put(ctx, kindCounter, counterName, cur)
	return cur
}

func canonicalizeFieldName(schema SObjectSchema, key string) string {
	for _, f := range schema.Fields {
		if strings.EqualFold(f.Name, key) {
			return f.Name
		}
	}
	return key
}

func applySObjectDefaultsAndDerived(ctx context.Context, t *Twin, schema SObjectSchema, fields map[string]any, isCreate bool) {
	now := sfTimestampNow()
	if isCreate {
		if _, ok := fields["OwnerId"]; !ok {
			fields["OwnerId"] = DefaultUserID
		}
		if _, ok := fields["IsDeleted"]; !ok {
			fields["IsDeleted"] = false
		}
		if _, ok := fields["CreatedDate"]; !ok {
			fields["CreatedDate"] = now
		}
	}
	fields["LastModifiedDate"] = now
	fields["SystemModstamp"] = now

	switch schema.Name {
	case "Contact":
		first := saasutil.StringParam(fields, "FirstName")
		last := saasutil.StringParam(fields, "LastName")
		full := strings.TrimSpace(first + " " + last)
		if full != "" {
			fields["Name"] = full
		}
	case "Lead":
		first := saasutil.StringParam(fields, "FirstName")
		last := saasutil.StringParam(fields, "LastName")
		full := strings.TrimSpace(first + " " + last)
		if full != "" {
			fields["Name"] = full
		}
		if isCreate {
			if saasutil.StringParam(fields, "Status") == "" {
				fields["Status"] = "Open - Not Contacted"
			}
			if _, ok := fields["IsConverted"]; !ok {
				fields["IsConverted"] = false
			}
		}
	case "Opportunity":
		stage := saasutil.StringParam(fields, "StageName")
		switch strings.ToLower(stage) {
		case "closed won":
			fields["IsClosed"] = true
			fields["IsWon"] = true
		case "closed lost":
			fields["IsClosed"] = true
			fields["IsWon"] = false
		default:
			if isCreate {
				if _, ok := fields["IsClosed"]; !ok {
					fields["IsClosed"] = false
				}
				if _, ok := fields["IsWon"]; !ok {
					fields["IsWon"] = false
				}
			}
		}
	case "Case":
		if isCreate {
			if saasutil.StringParam(fields, "CaseNumber") == "" {
				n := t.nextCounterLocked(ctx, "case_number", 1001)
				fields["CaseNumber"] = fmt.Sprintf("%08d", n)
			}
			if saasutil.StringParam(fields, "Status") == "" {
				fields["Status"] = "New"
			}
			if saasutil.StringParam(fields, "Priority") == "" {
				fields["Priority"] = "Medium"
			}
		}
		status := saasutil.StringParam(fields, "Status")
		fields["IsClosed"] = strings.EqualFold(status, "Closed")
	case "Task":
		if isCreate {
			if saasutil.StringParam(fields, "Status") == "" {
				fields["Status"] = "Not Started"
			}
			if saasutil.StringParam(fields, "Priority") == "" {
				fields["Priority"] = "Normal"
			}
		}
		status := saasutil.StringParam(fields, "Status")
		fields["IsClosed"] = strings.EqualFold(status, "Completed")
	}
}

func validateRequiredFields(schema SObjectSchema, fields map[string]any) []string {
	var missing []string
	for _, req := range schema.RequiredFields {
		if saasutil.StringParam(fields, req) == "" {
			missing = append(missing, req)
		}
	}
	return missing
}

func (t *Twin) upsertSeedRecordLocked(ctx context.Context, canonType string, rawFields map[string]any) (SObjectRecord, error) {
	schema := t.schemaForTypeLocked(ctx, canonType)
	fields := make(map[string]any, len(rawFields)+6)
	for k, v := range rawFields {
		if strings.EqualFold(k, "attributes") {
			continue
		}
		fields[canonicalizeFieldName(schema, k)] = v
	}

	id := saasutil.StringParam(fields, "Id")
	if id == "" {
		id = GenerateSalesforceID(schema.KeyPrefix)
	} else if len(id) == 15 {
		id = To18CharID(id)
	}
	fields["Id"] = id
	applySObjectDefaultsAndDerived(ctx, t, schema, fields, true)

	rec := SObjectRecord{
		Type:   schema.Name,
		ID:     id,
		Fields: fields,
	}
	if err := t.repo.Put(ctx, kindSObject, sobjectStorageKey(schema.Name, id), rec); err != nil {
		return SObjectRecord{}, err
	}
	return rec, nil
}

func formatSObjectResponse(version string, rec SObjectRecord, requestedFields []string) map[string]any {
	out := make(map[string]any, len(rec.Fields)+1)
	out["attributes"] = map[string]string{
		"type": rec.Type,
		"url":  fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, rec.Type, rec.ID),
	}
	if len(requestedFields) == 0 {
		maps.Copy(out, rec.Fields)
		return out
	}
	for _, req := range requestedFields {
		req = strings.TrimSpace(req)
		if req == "" {
			continue
		}
		foundKey, val, ok := lookupFieldCI(rec.Fields, req)
		if ok {
			out[foundKey] = val
		} else {
			out[req] = nil
		}
	}
	return out
}

func lookupFieldCI(fields map[string]any, name string) (string, any, bool) {
	if v, ok := fields[name]; ok {
		return name, v, true
	}
	for k, v := range fields {
		if strings.EqualFold(k, name) {
			return k, v, true
		}
	}
	return "", nil, false
}

// routeSObjects dispatches all routes under /services/data/v{version}/sobjects/...
func (t *Twin) routeSObjects(w http.ResponseWriter, r *http.Request, version string, parts []string) {
	// GET /sobjects -> list available sObjects
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
			return
		}
		t.handleListSObjects(w, r, version)
		return
	}

	rawType := parts[0]

	// /sobjects/{type}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t.handleSObjectBasicInfo(w, r, version, rawType)
		case http.MethodPost:
			t.handleCreateSObject(w, r, version, rawType)
		default:
			writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
		}
		return
	}

	// /sobjects/{type}/describe or /sobjects/{type}/{id}
	if len(parts) == 2 {
		if strings.EqualFold(parts[1], "describe") {
			if r.Method != http.MethodGet {
				writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
				return
			}
			t.handleDescribeSObject(w, r, version, rawType)
			return
		}
		id := parts[1]
		switch r.Method {
		case http.MethodGet:
			t.handleGetSObject(w, r, version, rawType, id)
		case http.MethodPatch:
			t.handleUpdateSObject(w, r, version, rawType, id)
		case http.MethodDelete:
			t.handleDeleteSObject(w, r, version, rawType, id)
		default:
			writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
		}
		return
	}

	// /sobjects/{type}/{externalIdField}/{value}
	if len(parts) == 3 {
		extField := parts[1]
		extValue := parts[2]
		switch r.Method {
		case http.MethodGet:
			t.handleGetByExternalID(w, r, version, rawType, extField, extValue)
		case http.MethodPatch:
			t.handleUpsertByExternalID(w, r, version, rawType, extField, extValue)
		case http.MethodDelete:
			t.handleDeleteByExternalID(w, r, version, rawType, extField, extValue)
		default:
			writeSFError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "HTTP Method '"+r.Method+"' not allowed")
		}
		return
	}

	writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
}

func sobjectSummaryMap(version string, s SObjectSchema) map[string]any {
	base := fmt.Sprintf("/services/data/%s/sobjects/%s", version, s.Name)
	return map[string]any{
		"name":        s.Name,
		"label":       s.Label,
		"labelPlural": s.LabelPlural,
		"keyPrefix":   s.KeyPrefix,
		"custom":      s.Custom,
		"createable":  true,
		"updateable":  true,
		"deletable":   true,
		"queryable":   true,
		"searchable":  true,
		"urls": map[string]string{
			"sobject":     base,
			"describe":    base + "/describe",
			"rowTemplate": base + "/{ID}",
		},
	}
}

func (t *Twin) handleListSObjects(w http.ResponseWriter, r *http.Request, version string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	schemas := t.listSchemasLocked(r.Context())
	items := make([]map[string]any, 0, len(schemas))
	for _, s := range schemas {
		items = append(items, sobjectSummaryMap(version, s))
	}
	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"encoding":     "UTF-8",
		"maxBatchSize": 200,
		"sobjects":     items,
	})
}

func (t *Twin) handleSObjectBasicInfo(w http.ResponseWriter, r *http.Request, version, rawType string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	canonType, ok := t.resolveObjectTypeLocked(r.Context(), rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	schema := t.schemaForTypeLocked(r.Context(), canonType)
	recs, _ := t.listRecordsByTypeLocked(r.Context(), canonType)

	recent := make([]map[string]any, 0, len(recs))
	for i := len(recs) - 1; i >= 0 && len(recent) < 10; i-- {
		rec := recs[i]
		nameVal := saasutil.StringParam(rec.Fields, "Name")
		if nameVal == "" {
			nameVal = saasutil.StringParam(rec.Fields, "Subject")
		}
		if nameVal == "" {
			nameVal = saasutil.StringParam(rec.Fields, "CaseNumber")
		}
		recent = append(recent, map[string]any{
			"attributes": map[string]string{
				"type": rec.Type,
				"url":  fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, rec.Type, rec.ID),
			},
			"Id":   rec.ID,
			"Name": nameVal,
		})
	}

	saasutil.WriteJSON(w, http.StatusOK, map[string]any{
		"objectDescribe": sobjectSummaryMap(version, schema),
		"recentItems":    recent,
	})
}

func (t *Twin) handleDescribeSObject(w http.ResponseWriter, r *http.Request, version, rawType string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	canonType, ok := t.resolveObjectTypeLocked(r.Context(), rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	schema := t.schemaForTypeLocked(r.Context(), canonType)

	// Merge any dynamically observed fields from stored records (e.g. custom fields on standard/custom objects).
	fields := append([]FieldDescribe(nil), schema.Fields...)
	seen := make(map[string]bool, len(fields))
	for _, f := range fields {
		seen[strings.ToLower(f.Name)] = true
	}
	if recs, err := t.listRecordsByTypeLocked(r.Context(), canonType); err == nil {
		var extraNames []string
		for _, rec := range recs {
			for k := range rec.Fields {
				if !seen[strings.ToLower(k)] {
					seen[strings.ToLower(k)] = true
					extraNames = append(extraNames, k)
				}
			}
		}
		sort.Strings(extraNames)
		for _, k := range extraNames {
			isCustom := strings.HasSuffix(strings.ToLower(k), "__c")
			fields = append(fields, FieldDescribe{
				Name:       k,
				Label:      strings.ReplaceAll(strings.TrimSuffix(k, "__c"), "_", " "),
				Type:       "string",
				Length:     255,
				Nillable:   true,
				Createable: true,
				Updateable: true,
				ExternalID: isCustom && strings.Contains(strings.ToLower(k), "external"),
				IDLookup:   isCustom && strings.Contains(strings.ToLower(k), "external"),
				Custom:     isCustom,
			})
		}
	}

	resp := sobjectSummaryMap(version, schema)
	resp["fields"] = fields
	saasutil.WriteJSON(w, http.StatusOK, resp)
}

func (t *Twin) handleCreateSObject(w http.ResponseWriter, r *http.Request, version, rawType string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil || body == nil {
		writeSFError(w, http.StatusBadRequest, "JSON_PARSER_ERROR", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, true)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	schema := t.schemaForTypeLocked(ctx, canonType)

	fields := make(map[string]any, len(body)+6)
	for k, v := range body {
		if strings.EqualFold(k, "attributes") {
			continue
		}
		if strings.EqualFold(k, "Id") {
			writeSFError(w, http.StatusBadRequest, "INVALID_FIELD_FOR_INSERT_UPDATE", "Unable to create/update fields: Id", "Id")
			return
		}
		fields[canonicalizeFieldName(schema, k)] = v
	}

	if missing := validateRequiredFields(schema, fields); len(missing) > 0 {
		writeSFError(w, http.StatusBadRequest, "REQUIRED_FIELD_MISSING",
			fmt.Sprintf("Required fields are missing: [%s]", strings.Join(missing, ", ")), missing...)
		return
	}

	id := GenerateSalesforceID(schema.KeyPrefix)
	fields["Id"] = id
	applySObjectDefaultsAndDerived(ctx, t, schema, fields, true)

	rec := SObjectRecord{
		Type:   schema.Name,
		ID:     id,
		Fields: fields,
	}
	if err := t.repo.Put(ctx, kindSObject, sobjectStorageKey(schema.Name, id), rec); err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}

	t.dispatchWebhookLocked(ctx, schema.Name, "created", id, fields)

	w.Header().Set("Location", fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, schema.Name, id))
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":      id,
		"success": true,
		"errors":  []any{},
	})
}

func (t *Twin) handleGetSObject(w http.ResponseWriter, r *http.Request, version, rawType, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	rec, found, err := t.getRecordLocked(ctx, canonType, id)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	if !found {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}

	var reqFields []string
	if rawFields := strings.TrimSpace(r.URL.Query().Get("fields")); rawFields != "" {
		reqFields = strings.Split(rawFields, ",")
	}
	saasutil.WriteJSON(w, http.StatusOK, formatSObjectResponse(version, rec, reqFields))
}

func (t *Twin) handleUpdateSObject(w http.ResponseWriter, r *http.Request, _, rawType, id string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil || body == nil {
		writeSFError(w, http.StatusBadRequest, "JSON_PARSER_ERROR", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	rec, found, err := t.getRecordLocked(ctx, canonType, id)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	if !found {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	schema := t.schemaForTypeLocked(ctx, canonType)

	for k, v := range body {
		if strings.EqualFold(k, "attributes") {
			continue
		}
		if strings.EqualFold(k, "Id") {
			writeSFError(w, http.StatusBadRequest, "INVALID_FIELD_FOR_INSERT_UPDATE", "Unable to create/update fields: Id", "Id")
			return
		}
		canonKey := canonicalizeFieldName(schema, k)
		if existingKey, _, exists := lookupFieldCI(rec.Fields, canonKey); exists {
			rec.Fields[existingKey] = v
		} else {
			rec.Fields[canonKey] = v
		}
	}

	applySObjectDefaultsAndDerived(ctx, t, schema, rec.Fields, false)

	if err := t.repo.Put(ctx, kindSObject, sobjectStorageKey(rec.Type, rec.ID), rec); err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}

	t.dispatchWebhookLocked(ctx, rec.Type, "updated", rec.ID, rec.Fields)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) handleDeleteSObject(w http.ResponseWriter, r *http.Request, _, rawType, id string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	rec, found, err := t.getRecordLocked(ctx, canonType, id)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	if !found {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	if _, err := t.repo.Delete(ctx, kindSObject, sobjectStorageKey(rec.Type, rec.ID)); err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}

	t.dispatchWebhookLocked(ctx, rec.Type, "deleted", rec.ID, rec.Fields)
	w.WriteHeader(http.StatusNoContent)
}

func (t *Twin) findByExternalIDLocked(ctx context.Context, canonType, fieldName, value string) ([]SObjectRecord, error) {
	recs, err := t.listRecordsByTypeLocked(ctx, canonType)
	if err != nil {
		return nil, err
	}
	var matches []SObjectRecord
	for _, rec := range recs {
		_, v, ok := lookupFieldCI(rec.Fields, fieldName)
		if !ok || v == nil {
			continue
		}
		if fmt.Sprint(v) == value {
			matches = append(matches, rec)
		}
	}
	return matches, nil
}

func (t *Twin) handleGetByExternalID(w http.ResponseWriter, r *http.Request, version, rawType, extField, extValue string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	matches, err := t.findByExternalIDLocked(ctx, canonType, extField, extValue)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	if len(matches) == 0 {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	if len(matches) > 1 {
		urls := make([]string, 0, len(matches))
		for _, m := range matches {
			urls = append(urls, fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, m.Type, m.ID))
		}
		saasutil.WriteJSON(w, http.StatusMultipleChoices, urls)
		return
	}

	var reqFields []string
	if rawFields := strings.TrimSpace(r.URL.Query().Get("fields")); rawFields != "" {
		reqFields = strings.Split(rawFields, ",")
	}
	saasutil.WriteJSON(w, http.StatusOK, formatSObjectResponse(version, matches[0], reqFields))
}

func (t *Twin) handleUpsertByExternalID(w http.ResponseWriter, r *http.Request, version, rawType, extField, extValue string) {
	var body map[string]any
	if err := saasutil.DecodeJSON(r, &body); err != nil || body == nil {
		writeSFError(w, http.StatusBadRequest, "JSON_PARSER_ERROR", "Malformed JSON request body")
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, true)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	schema := t.schemaForTypeLocked(ctx, canonType)
	canonExtField := canonicalizeFieldName(schema, extField)

	// Reject body if it specifies a conflicting value for the external ID field.
	if _, v, ok := lookupFieldCI(body, canonExtField); ok && v != nil && fmt.Sprint(v) != extValue {
		writeSFError(w, http.StatusBadRequest, "INVALID_FIELD_FOR_INSERT_UPDATE",
			fmt.Sprintf("External ID field %s in request body does not match URL value", canonExtField), canonExtField)
		return
	}

	matches, err := t.findByExternalIDLocked(ctx, canonType, canonExtField, extValue)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	if len(matches) > 1 {
		urls := make([]string, 0, len(matches))
		for _, m := range matches {
			urls = append(urls, fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, m.Type, m.ID))
		}
		saasutil.WriteJSON(w, http.StatusMultipleChoices, urls)
		return
	}

	// Update existing record -> 204 No Content.
	if len(matches) == 1 {
		rec := matches[0]
		for k, v := range body {
			if strings.EqualFold(k, "attributes") {
				continue
			}
			if strings.EqualFold(k, "Id") {
				writeSFError(w, http.StatusBadRequest, "INVALID_FIELD_FOR_INSERT_UPDATE", "Unable to create/update fields: Id", "Id")
				return
			}
			canonKey := canonicalizeFieldName(schema, k)
			if existingKey, _, exists := lookupFieldCI(rec.Fields, canonKey); exists {
				rec.Fields[existingKey] = v
			} else {
				rec.Fields[canonKey] = v
			}
		}
		rec.Fields[canonExtField] = extValue
		applySObjectDefaultsAndDerived(ctx, t, schema, rec.Fields, false)

		if err := t.repo.Put(ctx, kindSObject, sobjectStorageKey(rec.Type, rec.ID), rec); err != nil {
			writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
			return
		}
		t.dispatchWebhookLocked(ctx, rec.Type, "updated", rec.ID, rec.Fields)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Insert new record -> 201 Created.
	fields := make(map[string]any, len(body)+7)
	for k, v := range body {
		if strings.EqualFold(k, "attributes") {
			continue
		}
		if strings.EqualFold(k, "Id") {
			writeSFError(w, http.StatusBadRequest, "INVALID_FIELD_FOR_INSERT_UPDATE", "Unable to create/update fields: Id", "Id")
			return
		}
		fields[canonicalizeFieldName(schema, k)] = v
	}
	fields[canonExtField] = extValue

	if missing := validateRequiredFields(schema, fields); len(missing) > 0 {
		writeSFError(w, http.StatusBadRequest, "REQUIRED_FIELD_MISSING",
			fmt.Sprintf("Required fields are missing: [%s]", strings.Join(missing, ", ")), missing...)
		return
	}

	id := GenerateSalesforceID(schema.KeyPrefix)
	fields["Id"] = id
	applySObjectDefaultsAndDerived(ctx, t, schema, fields, true)

	rec := SObjectRecord{
		Type:   schema.Name,
		ID:     id,
		Fields: fields,
	}
	if err := t.repo.Put(ctx, kindSObject, sobjectStorageKey(schema.Name, id), rec); err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}

	t.dispatchWebhookLocked(ctx, schema.Name, "created", id, fields)
	w.Header().Set("Location", fmt.Sprintf("/services/data/%s/sobjects/%s/%s", version, schema.Name, id))
	saasutil.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":      id,
		"success": true,
		"errors":  []any{},
		"created": true,
	})
}

func (t *Twin) handleDeleteByExternalID(w http.ResponseWriter, r *http.Request, _, rawType, extField, extValue string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ctx := r.Context()
	canonType, ok := t.resolveObjectTypeLocked(ctx, rawType, false)
	if !ok {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	matches, err := t.findByExternalIDLocked(ctx, canonType, extField, extValue)
	if err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	if len(matches) == 0 {
		writeSFError(w, http.StatusNotFound, "NOT_FOUND", "The requested resource does not exist")
		return
	}
	rec := matches[0]
	if _, err := t.repo.Delete(ctx, kindSObject, sobjectStorageKey(rec.Type, rec.ID)); err != nil {
		writeSFError(w, http.StatusInternalServerError, "UNKNOWN_EXCEPTION", err.Error())
		return
	}
	t.dispatchWebhookLocked(ctx, rec.Type, "deleted", rec.ID, rec.Fields)
	w.WriteHeader(http.StatusNoContent)
}
