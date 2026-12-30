package bamboohr

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// DefaultAPIKey is the built-in BambooHR API key used with HTTP Basic Auth (<api_key>:x).
	DefaultAPIKey = "simverse_bamboohr_api_key"
	// DefaultOAuthToken is the built-in BambooHR OAuth 2.0 Bearer access token.
	DefaultOAuthToken = "simverse_bamboohr_oauth_token"
	// DefaultOAuthClientID is the built-in OAuth 2.0 client ID for token exchange.
	DefaultOAuthClientID = "simverse-bamboohr-client"
	// DefaultOAuthClientSecret is the built-in OAuth 2.0 client secret for token exchange.
	DefaultOAuthClientSecret = "simverse-bamboohr-secret"
	// DefaultCompanyDomain is the fallback BambooHR company subdomain when using the /v1/... alias.
	DefaultCompanyDomain = "acme"

	kindConfig         = "config"
	kindCounters       = "counters"
	kindEmployee       = "employee"
	kindTimeOffRequest = "time_off_request"
	kindHoliday        = "holiday"
	kindWebhook        = "webhook"
)

// TwinConfig holds twin-level metadata persisted in the store.
type TwinConfig struct {
	CompanyDomain string `json:"company_domain"`
}

// Counters tracks sequential numeric IDs for BambooHR resources.
type Counters struct {
	NextEmployeeID int64 `json:"next_employee_id"`
	NextTimeOffID  int64 `json:"next_time_off_id"`
	NextHolidayID  int64 `json:"next_holiday_id"`
	NextWebhookID  int64 `json:"next_webhook_id"`
}

func defaultCounters() Counters {
	return Counters{
		NextEmployeeID: 101,
		NextTimeOffID:  1,
		NextHolidayID:  1,
		NextWebhookID:  1,
	}
}

// FieldMeta describes a BambooHR employee field in directory and metadata responses.
type FieldMeta struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
}

// StandardDirectoryFields returns BambooHR's standard directory field definitions.
func StandardDirectoryFields() []FieldMeta {
	return []FieldMeta{
		{ID: "displayName", Type: "text", Name: "Display name"},
		{ID: "firstName", Type: "text", Name: "First name"},
		{ID: "lastName", Type: "text", Name: "Last name"},
		{ID: "preferredName", Type: "text", Name: "Preferred name"},
		{ID: "jobTitle", Type: "list", Name: "Job title"},
		{ID: "workPhone", Type: "phone", Name: "Work phone"},
		{ID: "mobilePhone", Type: "phone", Name: "Mobile phone"},
		{ID: "workEmail", Type: "email", Name: "Work email"},
		{ID: "department", Type: "list", Name: "Department"},
		{ID: "location", Type: "list", Name: "Location"},
		{ID: "division", Type: "list", Name: "Division"},
		{ID: "supervisor", Type: "employee", Name: "Reporting to"},
		{ID: "photoUploaded", Type: "bool", Name: "Photo uploaded"},
		{ID: "photoUrl", Type: "url", Name: "Photo URL"},
		{ID: "status", Type: "status", Name: "Status"},
	}
}

// AllFieldCatalog returns BambooHR's field metadata catalog for GET /v1/meta/fields.
func AllFieldCatalog() []FieldMeta {
	fields := StandardDirectoryFields()
	extra := []FieldMeta{
		{ID: "gender", Type: "gender", Name: "Gender"},
		{ID: "hireDate", Type: "date", Name: "Hire date"},
		{ID: "terminationDate", Type: "date", Name: "Termination date"},
		{ID: "employmentHistoryStatus", Type: "list", Name: "Employment Status"},
		{ID: "employeeNumber", Type: "text", Name: "Employee #"},
		{ID: "supervisorId", Type: "integer", Name: "Supervisor ID"},
		{ID: "supervisorEId", Type: "integer", Name: "Supervisor Employee ID"},
		{ID: "linkedIn", Type: "text", Name: "LinkedIn URL"},
		{ID: "workPhoneExtension", Type: "text", Name: "Work Ext."},
	}
	return append(fields, extra...)
}

var fieldNameLookup = func() map[string]string {
	m := make(map[string]string)
	for _, f := range AllFieldCatalog() {
		m[f.ID] = f.Name
	}
	return m
}()

// Employee represents a BambooHR employee record persisted in the store.
type Employee struct {
	ID                  string            `json:"id"`
	Fields              map[string]string `json:"fields"`
	PhotoUploaded       bool              `json:"photoUploaded"`
	LastChanged         string            `json:"lastChanged"`
	LastChangedUnixNano int64             `json:"lastChangedUnixNano"`
	ChangeAction        string            `json:"changeAction"` // "Inserted", "Updated", "Deleted"
	Deleted             bool              `json:"deleted,omitempty"`
}

// GetField retrieves a field value by exact or case-insensitive BambooHR field name.
func (e *Employee) GetField(name string) (string, bool) {
	if e.Fields == nil {
		return "", false
	}
	if v, ok := e.Fields[name]; ok {
		return v, true
	}
	for k, v := range e.Fields {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

// DisplayName returns the employee's displayName or derives it from firstName + lastName.
func (e *Employee) DisplayName() string {
	if dn, ok := e.GetField("displayName"); ok && strings.TrimSpace(dn) != "" {
		return dn
	}
	fn, _ := e.GetField("firstName")
	ln, _ := e.GetField("lastName")
	full := strings.TrimSpace(fn + " " + ln)
	if full != "" {
		return full
	}
	return "Employee " + e.ID
}

// ChangedEmployee represents an entry in GET /v1/employees/changed.
type ChangedEmployee struct {
	ID          string `json:"id"`
	Action      string `json:"action"`
	LastChanged string `json:"lastChanged"`
}

// ChangedEmployeesResponse is the response envelope for GET /v1/employees/changed.
type ChangedEmployeesResponse struct {
	Latest    string                     `json:"latest"`
	Employees map[string]ChangedEmployee `json:"employees"`
}

// TimeOffType describes a BambooHR time-off category.
type TimeOffType struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Icon string `json:"icon,omitempty"`
}

// StandardTimeOffTypes returns the built-in BambooHR time-off categories.
func StandardTimeOffTypes() []TimeOffType {
	return []TimeOffType{
		{ID: "1", Name: "Vacation", Icon: "palm-tree"},
		{ID: "2", Name: "Sick", Icon: "stethoscope"},
		{ID: "3", Name: "Personal", Icon: "clock"},
		{ID: "4", Name: "Bereavement", Icon: "heart"},
		{ID: "5", Name: "Parental Leave", Icon: "baby"},
	}
}

func resolveTimeOffType(idOrName string) TimeOffType {
	q := strings.TrimSpace(idOrName)
	types := StandardTimeOffTypes()
	if q == "" {
		return types[0]
	}
	for _, tt := range types {
		if tt.ID == q || strings.EqualFold(tt.Name, q) {
			return tt
		}
	}
	return TimeOffType{ID: q, Name: "Time Off", Icon: "calendar"}
}

// TimeOffStatus captures the current approval state of a time-off request.
type TimeOffStatus struct {
	LastChanged         string `json:"lastChanged"`
	LastChangedByUserID string `json:"lastChangedByUserId"`
	Status              string `json:"status"`
}

// TimeOffAmount captures the quantity and unit of a time-off request.
type TimeOffAmount struct {
	Unit   string `json:"unit"`
	Amount string `json:"amount"`
}

// TimeOffNotes stores employee and manager notes on a time-off request.
type TimeOffNotes struct {
	Employee string `json:"employee,omitempty"`
	Manager  string `json:"manager,omitempty"`
}

// TimeOffRequest represents a BambooHR time-off request.
type TimeOffRequest struct {
	ID         string            `json:"id"`
	EmployeeID string            `json:"employeeId"`
	Name       string            `json:"name"`
	Status     TimeOffStatus     `json:"status"`
	Start      string            `json:"start"`
	End        string            `json:"end"`
	Created    string            `json:"created"`
	Type       TimeOffType       `json:"type"`
	Amount     TimeOffAmount     `json:"amount"`
	Dates      map[string]string `json:"dates,omitempty"`
	Notes      TimeOffNotes      `json:"notes,omitempty"`
}

// Holiday represents a company holiday returned by GET /v1/time_off/whos_out.
type Holiday struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Start string `json:"start"`
	End   string `json:"end"`
}

// WhosOutItem represents a single entry in GET /v1/time_off/whos_out.
type WhosOutItem struct {
	ID         any    `json:"id"`
	Type       string `json:"type"`
	EmployeeID any    `json:"employeeId,omitempty"`
	Name       string `json:"name"`
	Start      string `json:"start"`
	End        string `json:"end"`
}

// Webhook represents a BambooHR webhook subscription.
type Webhook struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	Created              string            `json:"created"`
	LastSent             *string           `json:"lastSent"`
	MonitorFields        []string          `json:"monitorFields"`
	PostFields           map[string]string `json:"postFields"`
	URL                  string            `json:"url"`
	Format               string            `json:"format"`
	Frequency            map[string]any    `json:"frequency,omitempty"`
	Limit                map[string]any    `json:"limit,omitempty"`
	IncludeCompanyDomain bool              `json:"includeCompanyDomain"`
	Events               []string          `json:"events,omitempty"`
	PrivateKey           string            `json:"privateKey,omitempty"`
	Active               bool              `json:"active"`
}

// WebhookView strips PrivateKey for list/get responses where secrets should not be re-exposed.
func (w Webhook) PublicView() Webhook {
	cp := w
	cp.PrivateKey = ""
	return cp
}

// ErrorEnvelope is the JSON error payload returned by the BambooHR twin.
type ErrorEnvelope struct {
	Error   string            `json:"error"`
	Message string            `json:"message"`
	Errors  []ErrorDetailItem `json:"errors,omitempty"`
}

// ErrorDetailItem provides structured error detail inside ErrorEnvelope.
type ErrorDetailItem struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

func idOrInt(id string) any {
	if n, err := strconv.Atoi(id); err == nil {
		return n
	}
	return id
}

func compareIDStrings(a, b string) bool {
	na, errA := strconv.ParseInt(a, 10, 64)
	nb, errB := strconv.ParseInt(b, 10, 64)
	if errA == nil && errB == nil {
		return na < nb
	}
	return a < b
}

func stringFromAny(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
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
