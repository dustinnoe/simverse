package threatintel

const (
	// DefaultVirusTotalAPIKey is the built-in VirusTotal v3 API key accepted via x-apikey or Bearer auth.
	DefaultVirusTotalAPIKey = "simverse-vt-api-key"
	// DefaultAbuseIPDBAPIKey is the built-in AbuseIPDB v2 API key accepted via Key, x-apikey, or Bearer auth.
	DefaultAbuseIPDBAPIKey = "simverse-abuseipdb-key"

	// EICARSHA256 is the canonical SHA-256 hash of the standard EICAR antivirus test file.
	EICARSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	// EICARSHA1 is the canonical SHA-1 hash of the standard EICAR antivirus test file.
	EICARSHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
	// EICARMD5 is the canonical MD5 hash of the standard EICAR antivirus test file.
	EICARMD5 = "44d88612fea8a8f36de82e1278abb02f"
	// PreseededMaliciousSHA256 is the pre-seeded malicious SHA-256 file indicator.
	PreseededMaliciousSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

const (
	authKindVT        = "vt_api_key"
	authKindAbuseIPDB = "abuseipdb_api_key"
)

const (
	kindMeta     = "meta"
	kindIP       = "ip"
	kindDomain   = "domain"
	kindFile     = "file"
	kindURL      = "url"
	kindAnalysis = "analysis"
	kindComment  = "comment"
)

type twinMeta struct {
	Bootstrapped bool `json:"bootstrapped"`
}

// AnalysisStats mirrors VirusTotal v3 last_analysis_stats and analysis stats.
type AnalysisStats struct {
	Harmless   int `json:"harmless"`
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Undetected int `json:"undetected"`
	Timeout    int `json:"timeout"`
}

// EngineResult represents a single security vendor's verdict in VirusTotal v3.
type EngineResult struct {
	Category   string `json:"category"`
	EngineName string `json:"engine_name"`
	Method     string `json:"method"`
	Result     string `json:"result"`
}

// Votes represents VirusTotal v3 community votes.
type Votes struct {
	Harmless  int `json:"harmless"`
	Malicious int `json:"malicious"`
}

// DNSRecord represents a passive DNS record returned on VirusTotal v3 domains.
type DNSRecord struct {
	Type  string `json:"type"`
	TTL   int    `json:"ttl"`
	Value string `json:"value"`
}

// AbuseReport represents a single AbuseIPDB v2 abuse report entry.
type AbuseReport struct {
	ReportedAt          string `json:"reportedAt"`
	Comment             string `json:"comment"`
	Categories          []int  `json:"categories"`
	ReporterID          int    `json:"reporterId"`
	ReporterCountryCode string `json:"reporterCountryCode"`
	ReporterCountryName string `json:"reporterCountryName"`
}

// IPIndicator stores unified VirusTotal v3 and AbuseIPDB v2 reputation state for an IP address.
type IPIndicator struct {
	IP                   string                  `json:"ip"`
	IsPublic             bool                    `json:"is_public"`
	IPVersion            int                     `json:"ip_version"`
	IsWhitelisted        bool                    `json:"is_whitelisted"`
	AbuseConfidenceScore int                     `json:"abuse_confidence_score"`
	CountryCode          string                  `json:"country_code"`
	CountryName          string                  `json:"country_name"`
	Continent            string                  `json:"continent"`
	UsageType            string                  `json:"usage_type"`
	ISP                  string                  `json:"isp"`
	Domain               string                  `json:"domain"`
	Hostnames            []string                `json:"hostnames"`
	IsTor                bool                    `json:"is_tor"`
	TotalReports         int                     `json:"total_reports"`
	NumDistinctUsers     int                     `json:"num_distinct_users"`
	LastReportedAt       string                  `json:"last_reported_at,omitempty"`
	Reports              []AbuseReport           `json:"reports,omitempty"`
	ASN                  int                     `json:"asn"`
	ASOwner              string                  `json:"as_owner"`
	Network              string                  `json:"network"`
	Reputation           int                     `json:"reputation"`
	Tags                 []string                `json:"tags"`
	LastAnalysisDate     int64                   `json:"last_analysis_date"`
	LastModificationDate int64                   `json:"last_modification_date"`
	LastAnalysisStats    AnalysisStats           `json:"last_analysis_stats"`
	LastAnalysisResults  map[string]EngineResult `json:"last_analysis_results,omitempty"`
	TotalVotes           Votes                   `json:"total_votes"`
}

// DomainIndicator stores VirusTotal v3 reputation state for a domain name.
type DomainIndicator struct {
	Domain               string                  `json:"domain"`
	Registrar            string                  `json:"registrar"`
	Reputation           int                     `json:"reputation"`
	Tags                 []string                `json:"tags"`
	Categories           map[string]string       `json:"categories,omitempty"`
	LastDNSRecords       []DNSRecord             `json:"last_dns_records,omitempty"`
	LastAnalysisDate     int64                   `json:"last_analysis_date"`
	LastModificationDate int64                   `json:"last_modification_date"`
	LastAnalysisStats    AnalysisStats           `json:"last_analysis_stats"`
	LastAnalysisResults  map[string]EngineResult `json:"last_analysis_results,omitempty"`
	TotalVotes           Votes                   `json:"total_votes"`
}

// ThreatClassification represents VirusTotal v3 popular_threat_classification.
type ThreatClassification struct {
	SuggestedThreatLabel string `json:"suggested_threat_label,omitempty"`
}

// FileIndicator stores VirusTotal v3 reputation state for a file hash (indexed by SHA-256, searchable by SHA-1/MD5).
type FileIndicator struct {
	SHA256                      string                  `json:"sha256"`
	SHA1                        string                  `json:"sha1,omitempty"`
	MD5                         string                  `json:"md5,omitempty"`
	MeaningfulName              string                  `json:"meaningful_name,omitempty"`
	Names                       []string                `json:"names,omitempty"`
	Size                        int64                   `json:"size"`
	TypeDescription             string                  `json:"type_description,omitempty"`
	Reputation                  int                     `json:"reputation"`
	Tags                        []string                `json:"tags"`
	PopularThreatClassification *ThreatClassification   `json:"popular_threat_classification,omitempty"`
	LastAnalysisDate            int64                   `json:"last_analysis_date"`
	LastModificationDate        int64                   `json:"last_modification_date"`
	LastAnalysisStats           AnalysisStats           `json:"last_analysis_stats"`
	LastAnalysisResults         map[string]EngineResult `json:"last_analysis_results,omitempty"`
	TotalVotes                  Votes                   `json:"total_votes"`
}

// URLIndicator stores VirusTotal v3 state for a submitted or seeded URL.
type URLIndicator struct {
	ID                   string                  `json:"id"`     // URL-safe base64 without padding
	SHA256               string                  `json:"sha256"` // SHA-256 of URL string
	URL                  string                  `json:"url"`
	LastFinalURL         string                  `json:"last_final_url"`
	Title                string                  `json:"title,omitempty"`
	TimesSubmitted       int                     `json:"times_submitted"`
	Reputation           int                     `json:"reputation"`
	Tags                 []string                `json:"tags"`
	LastHTTPResponseCode int                     `json:"last_http_response_code"`
	FirstSubmissionDate  int64                   `json:"first_submission_date"`
	LastSubmissionDate   int64                   `json:"last_submission_date"`
	LastAnalysisDate     int64                   `json:"last_analysis_date"`
	LastModificationDate int64                   `json:"last_modification_date"`
	LastAnalysisStats    AnalysisStats           `json:"last_analysis_stats"`
	LastAnalysisResults  map[string]EngineResult `json:"last_analysis_results,omitempty"`
	TotalVotes           Votes                   `json:"total_votes"`
}

// AnalysisRecord stores a VirusTotal v3 analysis object returned from POST /api/v3/urls.
type AnalysisRecord struct {
	ID      string                  `json:"id"`
	Status  string                  `json:"status"`
	Date    int64                   `json:"date"`
	URLID   string                  `json:"url_id,omitempty"`
	URL     string                  `json:"url,omitempty"`
	Stats   AnalysisStats           `json:"stats"`
	Results map[string]EngineResult `json:"results,omitempty"`
}

// CommentVotes represents VirusTotal v3 comment votes.
type CommentVotes struct {
	Abuse    int `json:"abuse"`
	Negative int `json:"negative"`
	Positive int `json:"positive"`
}

// CommentRecord stores a VirusTotal v3 analyst comment attached to an indicator.
type CommentRecord struct {
	ID         string       `json:"id"`
	Collection string       `json:"collection"` // ip_addresses | domains | files | urls
	ResourceID string       `json:"resource_id"`
	Date       int64        `json:"date"`
	Text       string       `json:"text"`
	HTML       string       `json:"html"`
	Tags       []string     `json:"tags"`
	Author     string       `json:"author,omitempty"`
	Votes      CommentVotes `json:"votes"`
}

// UpsertIndicatorRequest is the payload accepted by POST /api/v1/indicators and seed entries.
type UpsertIndicatorRequest struct {
	Type                 string            `json:"type"`      // ip | ip_address | domain | file | hash | url
	Value                string            `json:"value"`     // IP, domain, hash, or URL
	ID                   string            `json:"id"`        // Alias for value
	Indicator            string            `json:"indicator"` // Alias for value
	Verdict              string            `json:"verdict"`   // Optional shorthand: malicious | suspicious | clean
	Malicious            *int              `json:"malicious"`
	Suspicious           *int              `json:"suspicious"`
	Harmless             *int              `json:"harmless"`
	Undetected           *int              `json:"undetected"`
	Timeout              *int              `json:"timeout"`
	Reputation           *int              `json:"reputation"`
	Tags                 []string          `json:"tags"`
	AbuseConfidenceScore *int              `json:"abuse_confidence_score"`
	TotalReports         *int              `json:"total_reports"`
	NumDistinctUsers     *int              `json:"num_distinct_users"`
	IsWhitelisted        *bool             `json:"is_whitelisted"`
	IsTor                *bool             `json:"is_tor"`
	CountryCode          string            `json:"country_code"`
	CountryName          string            `json:"country_name"`
	Continent            string            `json:"continent"`
	UsageType            string            `json:"usage_type"`
	ISP                  string            `json:"isp"`
	Domain               string            `json:"domain"`
	Hostnames            []string          `json:"hostnames"`
	ASN                  int               `json:"asn"`
	ASOwner              string            `json:"as_owner"`
	Network              string            `json:"network"`
	Registrar            string            `json:"registrar"`
	Categories           map[string]string `json:"categories"`
	DNSRecords           []DNSRecord       `json:"dns_records"`
	SHA256               string            `json:"sha256"`
	SHA1                 string            `json:"sha1"`
	MD5                  string            `json:"md5"`
	MeaningfulName       string            `json:"meaningful_name"`
	Names                []string          `json:"names"`
	Size                 int64             `json:"size"`
	TypeDescription      string            `json:"type_description"`
	ThreatLabel          string            `json:"threat_label"`
	Title                string            `json:"title"`
}

// vtErrorEnvelope matches VirusTotal API v3 error JSON.
type vtErrorEnvelope struct {
	Error vtErrorBody `json:"error"`
}

type vtErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// abuseErrorEnvelope matches AbuseIPDB API v2 error JSON.
type abuseErrorEnvelope struct {
	Errors []abuseErrorItem `json:"errors"`
}

type abuseErrorItem struct {
	Detail string `json:"detail"`
	Status int    `json:"status"`
}
