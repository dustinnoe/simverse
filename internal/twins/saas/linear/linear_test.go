package linear_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/linear"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func newTestTwin(t *testing.T) (*linear.Twin, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "linear.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return linear.New("simverse", st), st
}

func doReq(t *testing.T, tw *linear.Twin, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rBody io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			rBody = strings.NewReader(v)
		default:
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rBody = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != nil {
		if _, hasCT := headers["Content-Type"]; !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	tw.Handler().ServeHTTP(rec, req)
	return rec
}

func doGraphQL(t *testing.T, tw *linear.Twin, authHeader, query string, vars map[string]any, opName string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	payload := map[string]any{"query": query}
	if vars != nil {
		payload["variables"] = vars
	}
	if opName != "" {
		payload["operationName"] = opName
	}
	headers := map[string]string{}
	if authHeader != "" {
		headers["Authorization"] = authHeader
	}
	rec := doReq(t, tw, http.MethodPost, "/graphql", payload, headers)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode graphql response (status %d): %v\nbody: %s", rec.Code, err, rec.Body.String())
	}
	return rec, out
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func assertAuthError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Errors []struct {
			Message    string         `json:"message"`
			Extensions map[string]any `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode 401 envelope: %v\nbody: %s", err, rec.Body.String())
	}
	if len(env.Errors) != 1 || env.Errors[0].Message != "Authentication required" || env.Errors[0].Extensions["code"] != "AUTHENTICATION_ERROR" {
		t.Fatalf("unexpected Linear 401 envelope: %s", rec.Body.String())
	}
}

func TestMetadataHealthAndRouting(t *testing.T) {
	tw, _ := newTestTwin(t)
	if tw.Name() != "linear" {
		t.Fatalf("expected name linear, got %q", tw.Name())
	}
	hosts := tw.Hostnames()
	if len(hosts) != 2 || hosts[0] != "linear.simverse" || hosts[1] != "api.linear.simverse" {
		t.Fatalf("unexpected hostnames: %v", hosts)
	}

	rec := doReq(t, tw, http.MethodGet, "/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/unknown/path", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown route, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodGet, "/graphql", nil, map[string]string{
		"Authorization": linear.DefaultAPIKey,
	})
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /graphql, got %d", rec.Code)
	}
}

func TestAuthenticationEnforcement(t *testing.T) {
	tw, _ := newTestTwin(t)
	viewerQuery := `{ viewer { id name email } }`

	// 1. Missing Authorization header -> 401 exact Linear envelope
	rec, _ := doGraphQL(t, tw, "", viewerQuery, nil, "")
	assertAuthError(t, rec)

	// 2. Wrong scheme: Personal API key passed WITH Bearer prefix -> 401
	rec, _ = doGraphQL(t, tw, "Bearer "+linear.DefaultAPIKey, viewerQuery, nil, "")
	assertAuthError(t, rec)

	// 3. Wrong scheme: Basic auth on /graphql -> 401
	rec, _ = doGraphQL(t, tw, basicHeader(linear.DefaultOAuthClientID, linear.DefaultOAuthClientSecret), viewerQuery, nil, "")
	assertAuthError(t, rec)

	// 4. Unknown API key -> 401
	rec, _ = doGraphQL(t, tw, "lin_api_unknown_key", viewerQuery, nil, "")
	assertAuthError(t, rec)

	// 5. Valid default Personal API key (raw, without Bearer) -> 200
	rec, resp := doGraphQL(t, tw, linear.DefaultAPIKey, viewerQuery, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with default API key, got %d: %s", rec.Code, rec.Body.String())
	}
	data := resp["data"].(map[string]any)
	viewer := data["viewer"].(map[string]any)
	if viewer["email"] != "admin@simverse.local" {
		t.Fatalf("unexpected viewer: %v", viewer)
	}

	// 6. Seeded custom API key, revoked API key, and seeded OAuth Bearer token
	if err := tw.Seed(context.Background(), map[string]any{
		"api_keys": []map[string]any{
			{"id": "custom-api", "token": "lin_api_custom_ops", "owner": "Simverse Admin"},
			{"id": "revoked-api", "token": "lin_api_revoked_ops", "owner": "old-ops", "revoked": true},
		},
		"credentials": []map[string]any{
			{"id": "seeded-oauth", "kind": saasutil.AuthKindOAuthAccess, "token": "lin_oauth_seeded_123", "owner": "Simverse Admin"},
		},
	}); err != nil {
		t.Fatalf("seed auth: %v", err)
	}

	rec, _ = doGraphQL(t, tw, "lin_api_custom_ops", viewerQuery, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with seeded custom API key, got %d", rec.Code)
	}
	rec, _ = doGraphQL(t, tw, "lin_api_revoked_ops", viewerQuery, nil, "")
	assertAuthError(t, rec)

	// Seeded OAuth token works with Bearer, rejected without Bearer
	rec, _ = doGraphQL(t, tw, "Bearer lin_oauth_seeded_123", viewerQuery, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with Bearer seeded OAuth token, got %d", rec.Code)
	}
	rec, _ = doGraphQL(t, tw, "lin_oauth_seeded_123", viewerQuery, nil, "")
	assertAuthError(t, rec)
}

func TestOAuth2FlowAndRevocation(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Invalid client credentials -> 401
	rec := doReq(t, tw, http.MethodPost, "/oauth/token", map[string]any{
		"grant_type":    "client_credentials",
		"client_id":     linear.DefaultOAuthClientID,
		"client_secret": "wrong-secret",
	}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong client secret, got %d", rec.Code)
	}

	// Missing code on authorization_code -> 400
	rec = doReq(t, tw, http.MethodPost, "/oauth/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     linear.DefaultOAuthClientID,
		"client_secret": linear.DefaultOAuthClientSecret,
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing authorization code, got %d", rec.Code)
	}

	// Valid authorization_code grant via form-urlencoded
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"auth_code_xyz"},
		"client_id":     {linear.DefaultOAuthClientID},
		"client_secret": {linear.DefaultOAuthClientSecret},
		"redirect_uri":  {"https://app.simverse/callback"},
	}
	rec = doReq(t, tw, http.MethodPost, "/oauth/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on authorization_code grant, got %d: %s", rec.Code, rec.Body.String())
	}
	var tokResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	accessTok, _ := tokResp["access_token"].(string)
	refreshTok, _ := tokResp["refresh_token"].(string)
	if !strings.HasPrefix(accessTok, "lin_oauth_") || !strings.HasPrefix(refreshTok, "lin_refresh_") {
		t.Fatalf("unexpected oauth tokens: %v", tokResp)
	}

	// Minted OAuth token works with Bearer, rejected without Bearer
	rec, _ = doGraphQL(t, tw, "Bearer "+accessTok, `{ organization { id name urlKey } }`, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with minted OAuth Bearer token, got %d: %s", rec.Code, rec.Body.String())
	}
	rec, _ = doGraphQL(t, tw, accessTok, `{ organization { id } }`, nil, "")
	assertAuthError(t, rec)

	// client_credentials grant using HTTP Basic auth
	rec = doReq(t, tw, http.MethodPost, "/oauth/token", map[string]any{
		"grant_type": "client_credentials",
	}, map[string]string{
		"Authorization": basicHeader(linear.DefaultOAuthClientID, linear.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client_credentials grant, got %d: %s", rec.Code, rec.Body.String())
	}

	// refresh_token grant
	rec = doReq(t, tw, http.MethodPost, "/oauth/token", map[string]any{
		"grant_type":    "refresh_token",
		"refresh_token": refreshTok,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d: %s", rec.Code, rec.Body.String())
	}
	var refreshed map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &refreshed)
	newAccessTok := refreshed["access_token"].(string)
	if newAccessTok == "" || newAccessTok == accessTok {
		t.Fatalf("expected new access token from refresh, got %q", newAccessTok)
	}

	// Unauthenticated revoke -> 401
	rec = doReq(t, tw, http.MethodPost, "/oauth/revoke", map[string]any{"access_token": accessTok}, nil)
	assertAuthError(t, rec)

	// Revoke first access token using Bearer self-revocation
	rec = doReq(t, tw, http.MethodPost, "/oauth/revoke", nil, map[string]string{
		"Authorization": "Bearer " + accessTok,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	// Revoked token must now fail with 401
	rec, _ = doGraphQL(t, tw, "Bearer "+accessTok, `{ viewer { id } }`, nil, "")
	assertAuthError(t, rec)

	// Refreshed token still works until revoked via Basic client credentials
	rec, _ = doGraphQL(t, tw, "Bearer "+newAccessTok, `{ viewer { id } }`, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for refreshed token, got %d", rec.Code)
	}
	rec = doReq(t, tw, http.MethodPost, "/oauth/revoke", map[string]any{
		"token": newAccessTok,
	}, map[string]string{
		"Authorization": basicHeader(linear.DefaultOAuthClientID, linear.DefaultOAuthClientSecret),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on client-authenticated revoke, got %d", rec.Code)
	}
	rec, _ = doGraphQL(t, tw, "Bearer "+newAccessTok, `{ viewer { id } }`, nil, "")
	assertAuthError(t, rec)
}

func TestGraphQLErrorsAndSyntaxFeatures(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Malformed JSON -> 400
	rec := doReq(t, tw, http.MethodPost, "/graphql", "{not valid json", map[string]string{
		"Authorization": linear.DefaultAPIKey,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", rec.Code)
	}

	// Empty query -> 400
	rec, _ = doGraphQL(t, tw, linear.DefaultAPIKey, "   ", nil, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty query, got %d", rec.Code)
	}

	// Parse error -> 400 GRAPHQL_PARSE_FAILED
	rec, resp := doGraphQL(t, tw, linear.DefaultAPIKey, `query { viewer { id `, nil, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on syntax error, got %d", rec.Code)
	}
	errs := resp["errors"].([]any)
	if errs[0].(map[string]any)["extensions"].(map[string]any)["code"] != "GRAPHQL_PARSE_FAILED" {
		t.Fatalf("expected GRAPHQL_PARSE_FAILED, got %v", errs)
	}

	// Unknown root field -> 400 GRAPHQL_VALIDATION_FAILED
	rec, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ nonExistentRoot { id } }`, nil, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field, got %d", rec.Code)
	}
	errs = resp["errors"].([]any)
	if errs[0].(map[string]any)["extensions"].(map[string]any)["code"] != "GRAPHQL_VALIDATION_FAILED" {
		t.Fatalf("expected GRAPHQL_VALIDATION_FAILED, got %v", errs)
	}

	// Multi-operation document with operationName, aliases, fragments, directives, and __typename
	doc := `
		fragment TeamBits on Team {
			__typename
			id
			key
			name
		}
		query GetOrg {
			org: organization {
				__typename
				name
				urlKey
			}
		}
		query GetTeams($includeStates: Boolean = true) {
			teams {
				nodes {
					...TeamBits
					states @include(if: $includeStates) {
						nodes { id name type }
					}
				}
			}
		}
	`
	rec, resp = doGraphQL(t, tw, linear.DefaultAPIKey, doc, nil, "GetOrg")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GetOrg, got %d: %s", rec.Code, rec.Body.String())
	}
	org := resp["data"].(map[string]any)["org"].(map[string]any)
	if org["__typename"] != "Organization" || org["urlKey"] != "simverse" {
		t.Fatalf("unexpected org result: %v", org)
	}

	rec, resp = doGraphQL(t, tw, linear.DefaultAPIKey, doc, map[string]any{"includeStates": true}, "GetTeams")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for GetTeams, got %d: %s", rec.Code, rec.Body.String())
	}
	teamNodes := resp["data"].(map[string]any)["teams"].(map[string]any)["nodes"].([]any)
	if len(teamNodes) != 1 {
		t.Fatalf("expected 1 default team, got %d", len(teamNodes))
	}
	eng := teamNodes[0].(map[string]any)
	if eng["key"] != "ENG" || eng["__typename"] != "Team" {
		t.Fatalf("unexpected team node: %v", eng)
	}
	states := eng["states"].(map[string]any)["nodes"].([]any)
	if len(states) != 6 {
		t.Fatalf("expected 6 default workflow states, got %d", len(states))
	}
}

func TestIssuesLifecycleFilteringPaginationAndComments(t *testing.T) {
	tw, _ := newTestTwin(t)

	// Fetch default team ID and workflow states
	_, resp := doGraphQL(t, tw, linear.DefaultAPIKey, `
		query {
			teams {
				nodes {
					id
					key
					states { nodes { id name type } }
				}
			}
			viewer { id }
		}
	`, nil, "")
	data := resp["data"].(map[string]any)
	viewerID := data["viewer"].(map[string]any)["id"].(string)
	engTeam := data["teams"].(map[string]any)["nodes"].([]any)[0].(map[string]any)
	engID := engTeam["id"].(string)

	stateByName := map[string]string{}
	for _, s := range engTeam["states"].(map[string]any)["nodes"].([]any) {
		sm := s.(map[string]any)
		stateByName[sm["name"].(string)] = sm["id"].(string)
	}

	// Query workflowStates filtered by team key
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		query($key: String!) {
			workflowStates(filter: { team: { key: { eq: $key } }, type: { eq: "started" } }) {
				nodes { id name type }
			}
		}
	`, map[string]any{"key": "ENG"}, "")
	startedStates := resp["data"].(map[string]any)["workflowStates"].(map[string]any)["nodes"].([]any)
	if len(startedStates) != 2 {
		t.Fatalf("expected 2 started states (In Progress, In Review), got %d: %v", len(startedStates), startedStates)
	}

	// Create a project first
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation($input: ProjectCreateInput!) {
			projectCreate(input: $input) {
				success
				project { id name state slugId teams { nodes { key } } }
			}
		}
	`, map[string]any{
		"input": map[string]any{
			"name":        "Q1 Security Hardening",
			"description": "Harden API tokens and webhooks",
			"teamIds":     []string{engID},
			"state":       "started",
			"leadId":      viewerID,
		},
	}, "")
	projPayload := resp["data"].(map[string]any)["projectCreate"].(map[string]any)
	if projPayload["success"] != true {
		t.Fatalf("expected projectCreate success, got %v", projPayload)
	}
	projectID := projPayload["project"].(map[string]any)["id"].(string)

	// Missing required input on issueCreate -> INVALID_INPUT error
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation {
			issueCreate(input: { teamId: "`+engID+`" }) {
				success
				issue { id }
			}
		}
	`, nil, "")
	if resp["errors"] == nil {
		t.Fatalf("expected INVALID_INPUT error when title missing, got %v", resp)
	}

	// Create 3 issues and verify auto-assigned ENG-1, ENG-2, ENG-3
	createIssue := func(title string, priority int, stateID, assigneeID, projID string) map[string]any {
		input := map[string]any{
			"teamId":      engID,
			"title":       title,
			"description": "Details for " + title,
			"priority":    priority,
		}
		if stateID != "" {
			input["stateId"] = stateID
		}
		if assigneeID != "" {
			input["assigneeId"] = assigneeID
		}
		if projID != "" {
			input["projectId"] = projID
		}
		rec, out := doGraphQL(t, tw, linear.DefaultAPIKey, `
			mutation($input: IssueCreateInput!) {
				issueCreate(input: $input) {
					success
					issue {
						id
						identifier
						number
						title
						priority
						priorityLabel
						state { id name type }
						team { id key }
						assignee { id name }
						project { id name }
					}
				}
			}
		`, map[string]any{"input": input}, "")
		if rec.Code != http.StatusOK || out["errors"] != nil {
			t.Fatalf("issueCreate failed: status=%d resp=%v", rec.Code, out)
		}
		return out["data"].(map[string]any)["issueCreate"].(map[string]any)["issue"].(map[string]any)
	}

	iss1 := createIssue("Fix OAuth token leak", 1, stateByName["In Progress"], viewerID, projectID)
	iss2 := createIssue("Add rate limiting", 2, stateByName["Todo"], "", projectID)
	iss3 := createIssue("Upgrade TLS certs", 3, stateByName["Done"], viewerID, "")

	if iss1["identifier"] != "ENG-1" || iss2["identifier"] != "ENG-2" || iss3["identifier"] != "ENG-3" {
		t.Fatalf("unexpected identifiers: %v, %v, %v", iss1["identifier"], iss2["identifier"], iss3["identifier"])
	}
	if iss1["priorityLabel"] != "Urgent" {
		t.Fatalf("expected Urgent priorityLabel, got %v", iss1["priorityLabel"])
	}

	// Lookup issue by UUID AND by identifier (case-insensitive)
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ issue(id: "eng-1") { id identifier title } }`, nil, "")
	if resp["data"].(map[string]any)["issue"].(map[string]any)["id"] != iss1["id"] {
		t.Fatalf("lookup by identifier eng-1 failed: %v", resp)
	}
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `query($id: String!) { issue(id: $id) { identifier } }`, map[string]any{"id": iss2["id"]}, "")
	if resp["data"].(map[string]any)["issue"].(map[string]any)["identifier"] != "ENG-2" {
		t.Fatalf("lookup by UUID failed: %v", resp)
	}

	// Lookup missing issue -> ENTITY_NOT_FOUND
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ issue(id: "ENG-999") { id } }`, nil, "")
	errs := resp["errors"].([]any)
	if errs[0].(map[string]any)["extensions"].(map[string]any)["code"] != "ENTITY_NOT_FOUND" {
		t.Fatalf("expected ENTITY_NOT_FOUND, got %v", resp)
	}

	// Filter issues by team key, state type, assignee, and priority
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		query {
			issues(filter: {
				team: { key: { eq: "ENG" } },
				state: { type: { eq: "started" } },
				priority: { lte: 2 },
				assignee: { id: { eq: "`+viewerID+`" } }
			}) {
				nodes { identifier title }
			}
		}
	`, nil, "")
	filtered := resp["data"].(map[string]any)["issues"].(map[string]any)["nodes"].([]any)
	if len(filtered) != 1 || filtered[0].(map[string]any)["identifier"] != "ENG-1" {
		t.Fatalf("unexpected filtered issues: %v", filtered)
	}

	// Pagination: first=2, then after=endCursor
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		query {
			issues(first: 2) {
				nodes { identifier }
				pageInfo { hasNextPage hasPreviousPage startCursor endCursor }
			}
		}
	`, nil, "")
	page1 := resp["data"].(map[string]any)["issues"].(map[string]any)
	p1Nodes := page1["nodes"].([]any)
	p1Info := page1["pageInfo"].(map[string]any)
	if len(p1Nodes) != 2 || p1Info["hasNextPage"] != true || p1Info["hasPreviousPage"] != false {
		t.Fatalf("unexpected page 1: %v", page1)
	}
	endCursor := p1Info["endCursor"].(string)

	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		query($after: String) {
			issues(first: 2, after: $after) {
				nodes { identifier }
				pageInfo { hasNextPage hasPreviousPage }
			}
		}
	`, map[string]any{"after": endCursor}, "")
	page2 := resp["data"].(map[string]any)["issues"].(map[string]any)
	p2Nodes := page2["nodes"].([]any)
	p2Info := page2["pageInfo"].(map[string]any)
	if len(p2Nodes) != 1 || p2Nodes[0].(map[string]any)["identifier"] != "ENG-3" || p2Info["hasNextPage"] != false || p2Info["hasPreviousPage"] != true {
		t.Fatalf("unexpected page 2: %v", page2)
	}

	// Update issue (transition ENG-2 to Done, unassign ENG-1)
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation($id: String!, $stateId: String!) {
			issueUpdate(id: $id, input: { title: "Add adaptive rate limiting", stateId: $stateId, priority: 1 }) {
				success
				issue { identifier title priority state { name type } completedAt }
			}
		}
	`, map[string]any{"id": "ENG-2", "stateId": stateByName["Done"]}, "")
	upd := resp["data"].(map[string]any)["issueUpdate"].(map[string]any)["issue"].(map[string]any)
	if upd["title"] != "Add adaptive rate limiting" || upd["state"].(map[string]any)["name"] != "Done" || upd["completedAt"] == nil {
		t.Fatalf("unexpected updated issue: %v", upd)
	}

	// Comment create (using ENG-1 identifier), query via issue.comments, update, delete
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation {
			commentCreate(input: { issueId: "ENG-1", body: "Rotated secret in staging." }) {
				success
				comment { id body user { email } issue { identifier } }
			}
		}
	`, nil, "")
	comment := resp["data"].(map[string]any)["commentCreate"].(map[string]any)["comment"].(map[string]any)
	commentID := comment["id"].(string)
	if comment["body"] != "Rotated secret in staging." || comment["issue"].(map[string]any)["identifier"] != "ENG-1" {
		t.Fatalf("unexpected comment: %v", comment)
	}
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ issue(id: "ENG-1") { comments { nodes { id body } } } }`, nil, "")
	cNodes := resp["data"].(map[string]any)["issue"].(map[string]any)["comments"].(map[string]any)["nodes"].([]any)
	if len(cNodes) != 1 || cNodes[0].(map[string]any)["id"] != commentID {
		t.Fatalf("expected 1 comment on ENG-1, got %v", cNodes)
	}

	// Archive ENG-3 -> excluded from default issues query, visible with includeArchived: true
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `mutation { issueArchive(id: "ENG-3") { success entity { identifier archivedAt } } }`, nil, "")
	arch := resp["data"].(map[string]any)["issueArchive"].(map[string]any)
	if arch["success"] != true || arch["entity"].(map[string]any)["archivedAt"] == nil {
		t.Fatalf("unexpected issueArchive result: %v", arch)
	}
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ issues { nodes { identifier } } }`, nil, "")
	if len(resp["data"].(map[string]any)["issues"].(map[string]any)["nodes"].([]any)) != 2 {
		t.Fatalf("expected 2 non-archived issues, got %v", resp)
	}
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ issues(includeArchived: true) { nodes { identifier } } }`, nil, "")
	if len(resp["data"].(map[string]any)["issues"].(map[string]any)["nodes"].([]any)) != 3 {
		t.Fatalf("expected 3 issues with includeArchived=true, got %v", resp)
	}

	// Delete ENG-2 -> removed, next issueCreate gets ENG-4 (monotonic)
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `mutation { issueDelete(id: "ENG-2") { success entityId } }`, nil, "")
	if resp["data"].(map[string]any)["issueDelete"].(map[string]any)["success"] != true {
		t.Fatalf("expected issueDelete success: %v", resp)
	}
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ issue(id: "ENG-2") { id } }`, nil, "")
	if resp["errors"] == nil {
		t.Fatalf("expected ENTITY_NOT_FOUND for deleted ENG-2")
	}
	iss4 := createIssue("Post-delete issue", 0, "", "", "")
	if iss4["identifier"] != "ENG-4" {
		t.Fatalf("expected monotonic identifier ENG-4 after delete, got %v", iss4["identifier"])
	}
}

func TestOutboundWebhooks(t *testing.T) {
	tw, _ := newTestTwin(t)

	type receivedHook struct {
		event     string
		signature string
		delivery  string
		rawBody   []byte
		parsed    map[string]any
	}
	var mu sync.Mutex
	var received []receivedHook
	ch := make(chan receivedHook, 10)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var parsed map[string]any
		_ = json.Unmarshal(body, &parsed)
		rec := receivedHook{
			event:     r.Header.Get("Linear-Event"),
			signature: r.Header.Get("Linear-Signature"),
			delivery:  r.Header.Get("Linear-Delivery"),
			rawBody:   body,
			parsed:    parsed,
		}
		mu.Lock()
		received = append(received, rec)
		mu.Unlock()
		ch <- rec
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Get default team ID
	_, resp := doGraphQL(t, tw, linear.DefaultAPIKey, `{ teams { nodes { id } } }`, nil, "")
	teamID := resp["data"].(map[string]any)["teams"].(map[string]any)["nodes"].([]any)[0].(map[string]any)["id"].(string)

	const secret = "lin_wh_test_signing_secret"
	// Create webhook via GraphQL
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation($input: WebhookCreateInput!) {
			webhookCreate(input: $input) {
				success
				webhook { id url enabled secret resourceTypes team { key } }
			}
		}
	`, map[string]any{
		"input": map[string]any{
			"url":           srv.URL,
			"teamId":        teamID,
			"resourceTypes": []string{"Issue", "Comment"},
			"secret":        secret,
			"enabled":       true,
			"label":         "CI Receiver",
		},
	}, "")
	whPayload := resp["data"].(map[string]any)["webhookCreate"].(map[string]any)
	if whPayload["success"] != true {
		t.Fatalf("webhookCreate failed: %v", resp)
	}
	whID := whPayload["webhook"].(map[string]any)["id"].(string)

	// Verify webhooks query lists it
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ webhooks { nodes { id url enabled resourceTypes } } }`, nil, "")
	whNodes := resp["data"].(map[string]any)["webhooks"].(map[string]any)["nodes"].([]any)
	if len(whNodes) != 1 || whNodes[0].(map[string]any)["id"] != whID {
		t.Fatalf("unexpected webhooks query result: %v", whNodes)
	}

	waitEvent := func(wantType, wantAction string) receivedHook {
		t.Helper()
		select {
		case h := <-ch:
			if h.event != wantType {
				t.Fatalf("expected Linear-Event=%q, got %q", wantType, h.event)
			}
			if h.delivery == "" {
				t.Fatalf("expected non-empty Linear-Delivery header")
			}
			expectedSig := saasutil.HMACSHA256Hex(secret, h.rawBody)
			if h.signature != expectedSig {
				t.Fatalf("signature mismatch: got %q, want %q", h.signature, expectedSig)
			}
			if h.parsed["type"] != wantType || h.parsed["action"] != wantAction {
				t.Fatalf("expected type=%q action=%q, got %v", wantType, wantAction, h.parsed)
			}
			return h
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for webhook %s.%s", wantType, wantAction)
			return receivedHook{}
		}
	}

	// 1. Issue create -> Issue / create
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation {
			issueCreate(input: { teamId: "`+teamID+`", title: "Webhook test issue" }) {
				issue { id identifier }
			}
		}
	`, nil, "")
	issueID := resp["data"].(map[string]any)["issueCreate"].(map[string]any)["issue"].(map[string]any)["id"].(string)
	h := waitEvent("Issue", "create")
	if h.parsed["data"].(map[string]any)["identifier"] != "ENG-1" {
		t.Fatalf("unexpected issue create webhook data: %v", h.parsed["data"])
	}

	// 2. Issue update -> Issue / update (with updatedFrom)
	_, _ = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation {
			issueUpdate(id: "`+issueID+`", input: { title: "Updated webhook title" }) {
				success
			}
		}
	`, nil, "")
	h = waitEvent("Issue", "update")
	if h.parsed["updatedFrom"].(map[string]any)["title"] != "Webhook test issue" {
		t.Fatalf("expected updatedFrom.title in webhook, got %v", h.parsed["updatedFrom"])
	}

	// 3. Comment create -> Comment / create
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation {
			commentCreate(input: { issueId: "`+issueID+`", body: "Investigating now" }) {
				comment { id }
			}
		}
	`, nil, "")
	commentID := resp["data"].(map[string]any)["commentCreate"].(map[string]any)["comment"].(map[string]any)["id"].(string)
	waitEvent("Comment", "create")

	// 4. Comment update -> Comment / update
	_, _ = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation {
			commentUpdate(id: "`+commentID+`", input: { body: "Root cause identified" }) {
				success
			}
		}
	`, nil, "")
	waitEvent("Comment", "update")

	// 5. Comment delete -> Comment / remove
	_, _ = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation { commentDelete(id: "`+commentID+`") { success } }
	`, nil, "")
	waitEvent("Comment", "remove")

	// 6. Issue delete -> Issue / remove
	_, _ = doGraphQL(t, tw, linear.DefaultAPIKey, `
		mutation { issueDelete(id: "`+issueID+`") { success } }
	`, nil, "")
	waitEvent("Issue", "remove")

	// Delete webhook
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `mutation { webhookDelete(id: "`+whID+`") { success entityId } }`, nil, "")
	if resp["data"].(map[string]any)["webhookDelete"].(map[string]any)["success"] != true {
		t.Fatalf("webhookDelete failed: %v", resp)
	}
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `{ webhooks { nodes { id } } }`, nil, "")
	if len(resp["data"].(map[string]any)["webhooks"].(map[string]any)["nodes"].([]any)) != 0 {
		t.Fatalf("expected 0 webhooks after delete")
	}
}

func TestSeedAndReset(t *testing.T) {
	tw, _ := newTestTwin(t)
	ctx := context.Background()

	seedData := map[string]any{
		"organization": map[string]any{
			"id":     "org-acme",
			"name":   "Acme Corp",
			"urlKey": "acme",
		},
		"users": []map[string]any{
			{"id": "user-alice", "name": "Alice Chen", "displayName": "alice", "email": "alice@acme.simverse", "admin": true},
			{"id": "user-bob", "name": "Bob Rivera", "displayName": "bob", "email": "bob@acme.simverse"},
		},
		"teams": []map[string]any{
			{"id": "team-sec", "key": "SEC", "name": "Security"},
		},
		"labels": []map[string]any{
			{"id": "lbl-sec", "name": "Security", "color": "#eb5757"},
			{"id": "lbl-p0", "name": "P0", "color": "#f2994a"},
		},
		"projects": []map[string]any{
			{"id": "proj-zt", "name": "Zero Trust Rollout", "state": "started", "leadId": "user-alice", "teamIds": []string{"team-sec"}},
		},
		"cycles": []map[string]any{
			{"id": "cyc-1", "number": 1, "name": "Cycle 1", "teamId": "team-sec", "startsAt": "2026-01-01T00:00:00Z", "endsAt": "2026-01-14T00:00:00Z"},
		},
		"issues": []map[string]any{
			{
				"id":         "iss-sec-1",
				"teamKey":    "SEC",
				"title":      "Audit compromised API key",
				"priority":   1,
				"stateName":  "In Progress",
				"assigneeId": "user-alice",
				"projectId":  "proj-zt",
				"cycleId":    "cyc-1",
				"labels":     []string{"Security", "P0"},
			},
		},
		"comments": []map[string]any{
			{"id": "cmt-1", "issueId": "iss-sec-1", "userId": "user-bob", "body": "Confirmed scope of leaked key."},
		},
		"api_keys": []map[string]any{
			{"id": "key-alice", "token": "lin_api_alice_sec", "owner": "Alice Chen", "email": "alice@acme.simverse"},
		},
	}

	if err := tw.Seed(ctx, seedData); err != nil {
		t.Fatalf("seed failed: %v", err)
	}

	// Authenticate as Alice and verify viewer, org, users, projects, cycles, and label-filtered issues
	_, resp := doGraphQL(t, tw, "lin_api_alice_sec", `
		query {
			viewer { id name email isMe }
			organization { name urlKey userCount }
			users { nodes { id name } }
			projects { nodes { id name lead { name } } }
			cycles { nodes { id number name team { key } } }
			issues(filter: { labels: { name: { eq: "Security" } } }) {
				nodes {
					identifier
					title
					state { name type }
					assignee { name }
					project { name }
					cycle { number }
					labels { nodes { name } }
					comments { nodes { body user { name } } }
				}
			}
		}
	`, nil, "")
	data := resp["data"].(map[string]any)
	if data["viewer"].(map[string]any)["email"] != "alice@acme.simverse" {
		t.Fatalf("expected viewer Alice, got %v", data["viewer"])
	}
	if data["organization"].(map[string]any)["urlKey"] != "acme" {
		t.Fatalf("expected org acme, got %v", data["organization"])
	}
	if len(data["users"].(map[string]any)["nodes"].([]any)) != 2 {
		t.Fatalf("expected 2 users, got %v", data["users"])
	}
	if len(data["projects"].(map[string]any)["nodes"].([]any)) != 1 {
		t.Fatalf("expected 1 project, got %v", data["projects"])
	}
	if len(data["cycles"].(map[string]any)["nodes"].([]any)) != 1 {
		t.Fatalf("expected 1 cycle, got %v", data["cycles"])
	}
	issNodes := data["issues"].(map[string]any)["nodes"].([]any)
	if len(issNodes) != 1 {
		t.Fatalf("expected 1 Security-labeled issue, got %v", issNodes)
	}
	sec1 := issNodes[0].(map[string]any)
	if sec1["identifier"] != "SEC-1" || sec1["state"].(map[string]any)["name"] != "In Progress" {
		t.Fatalf("unexpected seeded issue: %v", sec1)
	}

	// Next issue created on team-sec should be SEC-2
	_, resp = doGraphQL(t, tw, "lin_api_alice_sec", `
		mutation {
			issueCreate(input: { teamId: "team-sec", title: "Enable webhook HMAC verification" }) {
				issue { identifier }
			}
		}
	`, nil, "")
	if resp["data"].(map[string]any)["issueCreate"].(map[string]any)["issue"].(map[string]any)["identifier"] != "SEC-2" {
		t.Fatalf("expected SEC-2 after seeded SEC-1, got %v", resp)
	}

	// Reset wipes seeded records and custom API keys
	if err := tw.Reset(ctx); err != nil {
		t.Fatalf("reset failed: %v", err)
	}

	// Seeded Alice key is no longer valid after Reset
	rec, _ := doGraphQL(t, tw, "lin_api_alice_sec", `{ viewer { id } }`, nil, "")
	assertAuthError(t, rec)

	// Default API key works and workspace is cleanly reset to defaults (0 issues, default ENG team)
	_, resp = doGraphQL(t, tw, linear.DefaultAPIKey, `
		query {
			organization { urlKey }
			teams { nodes { key } }
			issues { nodes { identifier } }
			projects { nodes { id } }
		}
	`, nil, "")
	data = resp["data"].(map[string]any)
	if data["organization"].(map[string]any)["urlKey"] != "simverse" {
		t.Fatalf("expected reset org urlKey=simverse, got %v", data["organization"])
	}
	teamNodes := data["teams"].(map[string]any)["nodes"].([]any)
	if len(teamNodes) != 1 || teamNodes[0].(map[string]any)["key"] != "ENG" {
		t.Fatalf("expected default ENG team after reset, got %v", teamNodes)
	}
	if len(data["issues"].(map[string]any)["nodes"].([]any)) != 0 {
		t.Fatalf("expected 0 issues after reset, got %v", data["issues"])
	}
	if len(data["projects"].(map[string]any)["nodes"].([]any)) != 0 {
		t.Fatalf("expected 0 projects after reset, got %v", data["projects"])
	}
}
