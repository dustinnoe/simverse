package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newTestTwin(t *testing.T) (*Twin, *store.Store) {
	t.Helper()
	st := newTestStore(t)
	return New("simverse", st), st
}

func sigV4Header(accessKey, service string) map[string]string {
	return map[string]string{
		"Authorization": "AWS4-HMAC-SHA256 Credential=" + accessKey + "/20261229/us-east-1/" + service + "/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef",
	}
}

func bearerHeader(tok string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + tok,
	}
}

func apiKeyHeader(key string) map[string]string {
	return map[string]string{
		"X-API-Key": key,
	}
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	var autoCT string
	if body != nil {
		switch b := body.(type) {
		case string:
			rdr = strings.NewReader(b)
		case []byte:
			rdr = bytes.NewReader(b)
		case url.Values:
			rdr = strings.NewReader(b.Encode())
			autoCT = "application/x-www-form-urlencoded"
		default:
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			rdr = bytes.NewReader(raw)
			autoCT = "application/json"
		}
	}
	req := httptest.NewRequest(method, target, rdr)
	if autoCT != "" && (headers == nil || headers["Content-Type"] == "") {
		req.Header.Set("Content-Type", autoCT)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMetadataAndHealth(t *testing.T) {
	twin, _ := newTestTwin(t)
	if twin.Name() != "aws" {
		t.Fatalf("expected Name() == aws, got %q", twin.Name())
	}

	wantHosts := []string{
		"aws.simverse",
		"sts.aws.simverse",
		"iam.aws.simverse",
		"ec2.aws.simverse",
		"s3.aws.simverse",
		"secretsmanager.aws.simverse",
		"imds.aws.simverse",
	}
	gotHosts := twin.Hostnames()
	if len(gotHosts) != len(wantHosts) {
		t.Fatalf("hostnames length mismatch: want %v, got %v", wantHosts, gotHosts)
	}
	for i := range wantHosts {
		if gotHosts[i] != wantHosts[i] {
			t.Fatalf("host[%d]: want %q, got %q", i, wantHosts[i], gotHosts[i])
		}
	}

	// Custom TLD check.
	corp := New("corp.local", nil)
	if corp.Hostnames()[0] != "aws.corp.local" || corp.Hostnames()[6] != "imds.aws.corp.local" {
		t.Fatalf("unexpected custom TLD hostnames: %v", corp.Hostnames())
	}

	// Unauthenticated health check.
	rec := doReq(t, twin.Handler(), http.MethodGet, "https://aws.simverse/health", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if health["status"] != "ok" || health["service"] != "aws" || health["account_id"] != DefaultAccountID {
		t.Fatalf("unexpected health payload: %+v", health)
	}
}

func TestAuthenticationSchemesAndRevocation(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()

	// 1. Missing auth -> 403 XML on STS/EC2/S3, 403 JSON on Secrets Manager, 401 JSON on REST /iam.
	rec := doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "MissingAuthenticationToken") {
		t.Fatalf("expected 403 MissingAuthenticationToken XML, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{"Action": {"DescribeInstances"}}, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "<Code>AuthFailure</Code>") {
		t.Fatalf("expected 403 EC2 AuthFailure XML, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "https://s3.aws.simverse/", nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "<Code>AccessDenied</Code>") {
		t.Fatalf("expected 403 S3 AccessDenied XML, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "https://secretsmanager.aws.simverse/", map[string]any{}, map[string]string{
		"X-Amz-Target": "secretsmanager.ListSecrets",
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "MissingAuthenticationTokenException") {
		t.Fatalf("expected 403 Secrets Manager JSON error, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "https://aws.simverse/iam/users", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated REST /iam/users, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Invalid credentials -> 403.
	for _, hdr := range []map[string]string{
		sigV4Header("AKIAINVALIDKEY000000", "sts"),
		bearerHeader("wrong-bearer-token"),
		apiKeyHeader("wrong-api-key"),
		{"Authorization": "Basic YWRtaW46cGFzcw=="},
	} {
		rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, hdr)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for invalid auth %v, got %d: %s", hdr, rec.Code, rec.Body.String())
		}
	}

	// 3. Valid auth via SigV4, Bearer, and X-API-Key (both default bearer token and access key ID).
	for _, hdr := range []map[string]string{
		sigV4Header(DefaultAccessKeyID, "sts"),
		bearerHeader(DefaultBearerToken),
		apiKeyHeader(DefaultBearerToken),
		apiKeyHeader(DefaultAccessKeyID),
	} {
		rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, hdr)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for valid auth %v, got %d: %s", hdr, rec.Code, rec.Body.String())
		}
		var out xmlGetCallerIdentityResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal GetCallerIdentity: %v", err)
		}
		if out.Result.Account != DefaultAccountID || !strings.Contains(out.Result.Arn, DefaultUserName) {
			t.Fatalf("unexpected caller identity: %+v", out.Result)
		}
	}

	// 4. Create a key, verify it authenticates, deactivate it -> immediate 403, re-activate -> 200, delete -> 403.
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"CreateAccessKey"},
		"UserName": {DefaultUserName},
	}, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateAccessKey failed: %d %s", rec.Code, rec.Body.String())
	}
	var createKeyResp xmlCreateAccessKeyResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &createKeyResp); err != nil {
		t.Fatalf("decode CreateAccessKey: %v", err)
	}
	newKeyID := createKeyResp.Result.AccessKey.AccessKeyID
	if !strings.HasPrefix(newKeyID, "AKIA") || createKeyResp.Result.AccessKey.SecretAccessKey == "" {
		t.Fatalf("unexpected new access key: %+v", createKeyResp.Result.AccessKey)
	}

	// Works via SigV4.
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, sigV4Header(newKeyID, "sts"))
	if rec.Code != http.StatusOK {
		t.Fatalf("new access key should authenticate, got %d: %s", rec.Code, rec.Body.String())
	}

	// Set key to Inactive.
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":      {"UpdateAccessKey"},
		"UserName":    {DefaultUserName},
		"AccessKeyId": {newKeyID},
		"Status":      {"Inactive"},
	}, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("UpdateAccessKey Inactive failed: %d %s", rec.Code, rec.Body.String())
	}

	// Immediately rejected on SigV4 and X-API-Key!
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, sigV4Header(newKeyID, "sts"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("inactive key must be rejected via SigV4, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://aws.simverse/iam/users", nil, apiKeyHeader(newKeyID))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("inactive key must be rejected via X-API-Key, got %d", rec.Code)
	}

	// Re-activate -> succeeds again.
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":      {"UpdateAccessKey"},
		"AccessKeyId": {newKeyID},
		"Status":      {"Active"},
	}, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("re-activate failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, sigV4Header(newKeyID, "sts"))
	if rec.Code != http.StatusOK {
		t.Fatalf("reactivated key should work, got %d", rec.Code)
	}

	// Delete key -> rejected.
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":      {"DeleteAccessKey"},
		"AccessKeyId": {newKeyID},
	}, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteAccessKey failed: %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, sigV4Header(newKeyID, "sts"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("deleted key must be rejected, got %d", rec.Code)
	}
}

func TestIAMAndSTSQueryAndREST(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()
	auth := sigV4Header(DefaultAccessKeyID, "iam")

	// 1. CreateUser via Query API.
	rec := doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"CreateUser"},
		"UserName": {"ci-deployer"},
		"Path":     {"/automation/"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateUser failed: %d %s", rec.Code, rec.Body.String())
	}
	var createU xmlCreateUserResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &createU); err != nil {
		t.Fatalf("decode CreateUser: %v", err)
	}
	if createU.Result.User.UserName != "ci-deployer" || !strings.Contains(createU.Result.User.Arn, ":user/automation/ci-deployer") {
		t.Fatalf("unexpected created user: %+v", createU.Result.User)
	}

	// Duplicate CreateUser -> 409 EntityAlreadyExists.
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"CreateUser"},
		"UserName": {"ci-deployer"},
	}, auth)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate user, got %d", rec.Code)
	}

	// 2. ListUsers.
	rec = doReq(t, h, http.MethodGet, "https://iam.aws.simverse/?Action=ListUsers", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("ListUsers failed: %d", rec.Code)
	}
	var listU xmlListUsersResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &listU); err != nil {
		t.Fatalf("decode ListUsers: %v", err)
	}
	if len(listU.Result.Users) != 2 {
		t.Fatalf("expected 2 users (default + ci-deployer), got %d", len(listU.Result.Users))
	}

	// 3. AttachUserPolicy, ListAttachedUserPolicies, DetachUserPolicy.
	polArn := "arn:aws:iam::aws:policy/ReadOnlyAccess"
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":    {"AttachUserPolicy"},
		"UserName":  {"ci-deployer"},
		"PolicyArn": {polArn},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("AttachUserPolicy failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "https://iam.aws.simverse/?Action=ListAttachedUserPolicies&UserName=ci-deployer", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("ListAttachedUserPolicies failed: %d", rec.Code)
	}
	var listPol xmlListAttachedUserPoliciesResponse
	_ = xml.Unmarshal(rec.Body.Bytes(), &listPol)
	if len(listPol.Result.AttachedPolicies) != 1 || listPol.Result.AttachedPolicies[0].PolicyName != "ReadOnlyAccess" {
		t.Fatalf("unexpected attached policies: %+v", listPol.Result.AttachedPolicies)
	}

	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":    {"DetachUserPolicy"},
		"UserName":  {"ci-deployer"},
		"PolicyArn": {polArn},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("DetachUserPolicy failed: %d", rec.Code)
	}

	// 4. ListAccessKeys for default user.
	rec = doReq(t, h, http.MethodGet, "https://iam.aws.simverse/?Action=ListAccessKeys&UserName="+DefaultUserName, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("ListAccessKeys failed: %d", rec.Code)
	}
	var listAK xmlListAccessKeysResponse
	_ = xml.Unmarshal(rec.Body.Bytes(), &listAK)
	if len(listAK.Result.AccessKeyMetadata) != 1 || listAK.Result.AccessKeyMetadata[0].AccessKeyID != DefaultAccessKeyID {
		t.Fatalf("unexpected ListAccessKeys: %+v", listAK.Result.AccessKeyMetadata)
	}

	// 5. STS AssumeRole -> temporary ASIA credentials -> GetCallerIdentity reports assumed-role ARN.
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{
		"Action":          {"AssumeRole"},
		"RoleArn":         {"arn:aws:iam::" + DefaultAccountID + ":role/" + DefaultAdminRoleName},
		"RoleSessionName": {"ir-session-01"},
		"DurationSeconds": {"1800"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("AssumeRole failed: %d %s", rec.Code, rec.Body.String())
	}
	var assumeResp xmlAssumeRoleResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &assumeResp); err != nil {
		t.Fatalf("decode AssumeRole: %v", err)
	}
	if !strings.HasPrefix(assumeResp.Result.Credentials.AccessKeyID, "ASIA") || assumeResp.Result.Credentials.SessionToken == "" {
		t.Fatalf("unexpected AssumeRole credentials: %+v", assumeResp.Result.Credentials)
	}

	// Use temporary session creds against GetCallerIdentity.
	stsHdrs := sigV4Header(assumeResp.Result.Credentials.AccessKeyID, "sts")
	stsHdrs["X-Amz-Security-Token"] = assumeResp.Result.Credentials.SessionToken
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, stsHdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("assumed role GetCallerIdentity failed: %d %s", rec.Code, rec.Body.String())
	}
	var idResp xmlGetCallerIdentityResponse
	_ = xml.Unmarshal(rec.Body.Bytes(), &idResp)
	wantArn := "arn:aws:sts::" + DefaultAccountID + ":assumed-role/" + DefaultAdminRoleName + "/ir-session-01"
	if idResp.Result.Arn != wantArn {
		t.Fatalf("expected assumed role ARN %q, got %q", wantArn, idResp.Result.Arn)
	}

	// Wrong session token rejected.
	badStsHdrs := sigV4Header(assumeResp.Result.Credentials.AccessKeyID, "sts")
	badStsHdrs["X-Amz-Security-Token"] = "tampered-token"
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, badStsHdrs)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong session token, got %d", rec.Code)
	}

	// 6. REST /iam/... convenience endpoints.
	restAuth := bearerHeader(DefaultBearerToken)
	rec = doReq(t, h, http.MethodGet, "https://aws.simverse/iam/caller-identity", nil, restAuth)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), DefaultAccountID) {
		t.Fatalf("REST /iam/caller-identity failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "https://aws.simverse/iam/users", map[string]any{"user_name": "rest-bot"}, restAuth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /iam/users expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodPost, "https://aws.simverse/iam/users/rest-bot/access-keys", nil, restAuth)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /iam/users/rest-bot/access-keys expected 201, got %d", rec.Code)
	}
	var restKey struct {
		AccessKey AccessKey `json:"access_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &restKey)
	rec = doReq(t, h, http.MethodPatch, "https://aws.simverse/iam/users/rest-bot/access-keys/"+restKey.AccessKey.AccessKeyID, map[string]any{"status": "Inactive"}, restAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH access key expected 200, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodPost, "https://aws.simverse/iam/users/rest-bot/policies", map[string]any{"policy_arn": "arn:aws:iam::aws:policy/PowerUserAccess"}, restAuth)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST policy expected 200, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodDelete, "https://aws.simverse/iam/users/rest-bot/policies?policy_arn=arn:aws:iam::aws:policy/PowerUserAccess", nil, restAuth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE policy expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodDelete, "https://aws.simverse/iam/users/rest-bot", nil, restAuth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /iam/users/rest-bot expected 204, got %d", rec.Code)
	}

	// DeleteUser via Query API.
	rec = doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"DeleteUser"},
		"UserName": {"ci-deployer"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteUser failed: %d", rec.Code)
	}
}

func TestEC2InstancesAndSecurityGroups(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()
	auth := sigV4Header(DefaultAccessKeyID, "ec2")

	// 1. DescribeInstances returns baseline instance.
	rec := doReq(t, h, http.MethodGet, "https://ec2.aws.simverse/?Action=DescribeInstances", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("DescribeInstances failed: %d %s", rec.Code, rec.Body.String())
	}
	var desc xmlDescribeInstancesResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &desc); err != nil {
		t.Fatalf("decode DescribeInstances: %v", err)
	}
	if len(desc.ReservationSet) != 1 || desc.ReservationSet[0].InstancesSet[0].InstanceID != DefaultInstanceID {
		t.Fatalf("unexpected default instances: %+v", desc.ReservationSet)
	}

	// 2. RunInstances with tags.
	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":                         {"RunInstances"},
		"ImageId":                        {"ami-0abc12345"},
		"InstanceType":                   {"c6i.large"},
		"MaxCount":                       {"1"},
		"TagSpecification.1.Tag.1.Key":   {"Name"},
		"TagSpecification.1.Tag.1.Value": {"worker-01"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("RunInstances failed: %d %s", rec.Code, rec.Body.String())
	}
	var runResp xmlRunInstancesResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &runResp); err != nil {
		t.Fatalf("decode RunInstances: %v", err)
	}
	if len(runResp.InstancesSet) != 1 || !strings.HasPrefix(runResp.InstancesSet[0].InstanceID, "i-") {
		t.Fatalf("unexpected RunInstances output: %+v", runResp)
	}
	workerID := runResp.InstancesSet[0].InstanceID

	// Filter by tag:Name=worker-01.
	rec = doReq(t, h, http.MethodGet, "https://ec2.aws.simverse/?Action=DescribeInstances&Filter.1.Name=tag:Name&Filter.1.Value.1=worker-01", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered DescribeInstances failed: %d", rec.Code)
	}
	var descFiltered xmlDescribeInstancesResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &descFiltered); err != nil {
		t.Fatalf("decode filtered DescribeInstances: %v", err)
	}
	if len(descFiltered.ReservationSet) != 1 || descFiltered.ReservationSet[0].InstancesSet[0].InstanceID != workerID {
		t.Fatalf("tag filter mismatch: %+v", descFiltered.ReservationSet)
	}

	// 3. StopInstances -> StartInstances -> TerminateInstances.
	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":       {"StopInstances"},
		"InstanceId.1": {workerID},
	}, auth)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<name>stopped</name>") {
		t.Fatalf("StopInstances failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":       {"StartInstances"},
		"InstanceId.1": {workerID},
	}, auth)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<name>running</name>") {
		t.Fatalf("StartInstances failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":       {"TerminateInstances"},
		"InstanceId.1": {workerID},
	}, auth)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<name>terminated</name>") {
		t.Fatalf("TerminateInstances failed: %d %s", rec.Code, rec.Body.String())
	}

	// Starting a terminated instance fails with IncorrectInstanceState.
	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":       {"StartInstances"},
		"InstanceId.1": {workerID},
	}, auth)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "IncorrectInstanceState") {
		t.Fatalf("expected 400 IncorrectInstanceState, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Security Groups: Describe, Authorize (indexed + flat), Duplicate rejection, Revoke.
	rec = doReq(t, h, http.MethodGet, "https://ec2.aws.simverse/?Action=DescribeSecurityGroups&GroupId.1="+DefaultSecurityGroupID, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("DescribeSecurityGroups failed: %d %s", rec.Code, rec.Body.String())
	}
	var sgDesc xmlDescribeSecurityGroupsResponse
	_ = xml.Unmarshal(rec.Body.Bytes(), &sgDesc)
	if len(sgDesc.SecurityGroupInfo) != 1 || len(sgDesc.SecurityGroupInfo[0].IpPermissions) != 1 {
		t.Fatalf("unexpected default security group: %+v", sgDesc.SecurityGroupInfo)
	}

	// Authorize SSH 22 from 0.0.0.0/0 using AWS indexed IpPermissions.
	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":                               {"AuthorizeSecurityGroupIngress"},
		"GroupId":                              {DefaultSecurityGroupID},
		"IpPermissions.1.IpProtocol":           {"tcp"},
		"IpPermissions.1.FromPort":             {"22"},
		"IpPermissions.1.ToPort":               {"22"},
		"IpPermissions.1.IpRanges.1.CidrIp":    {"0.0.0.0/0"},
		"IpPermissions.1.IpRanges.1.Description": {"Temp SSH"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("AuthorizeSecurityGroupIngress failed: %d %s", rec.Code, rec.Body.String())
	}

	// Duplicate fails with InvalidPermission.Duplicate.
	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":     {"AuthorizeSecurityGroupIngress"},
		"GroupId":    {DefaultSecurityGroupID},
		"IpProtocol": {"tcp"},
		"FromPort":   {"22"},
		"ToPort":     {"22"},
		"CidrIp":     {"0.0.0.0/0"},
	}, auth)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidPermission.Duplicate") {
		t.Fatalf("expected 400 duplicate rule, got %d: %s", rec.Code, rec.Body.String())
	}

	// Revoke SSH rule using flat params.
	rec = doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":     {"RevokeSecurityGroupIngress"},
		"GroupId":    {DefaultSecurityGroupID},
		"IpProtocol": {"tcp"},
		"FromPort":   {"22"},
		"ToPort":     {"22"},
		"CidrIp":     {"0.0.0.0/0"},
	}, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("RevokeSecurityGroupIngress failed: %d %s", rec.Code, rec.Body.String())
	}

	// Confirm back to 1 ingress rule.
	rec = doReq(t, h, http.MethodGet, "https://ec2.aws.simverse/?Action=DescribeSecurityGroups&GroupId.1="+DefaultSecurityGroupID, nil, auth)
	var sgDescAfter xmlDescribeSecurityGroupsResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &sgDescAfter); err != nil {
		t.Fatalf("decode DescribeSecurityGroups after revoke: %v", err)
	}
	if len(sgDescAfter.SecurityGroupInfo) != 1 || len(sgDescAfter.SecurityGroupInfo[0].IpPermissions) != 1 {
		t.Fatalf("expected 1 rule after revoke, got %+v", sgDescAfter.SecurityGroupInfo)
	}
}

func TestS3BucketsAndObjects(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()
	auth := sigV4Header(DefaultAccessKeyID, "s3")

	// 1. List buckets on s3.aws.simverse.
	rec := doReq(t, h, http.MethodGet, "https://s3.aws.simverse/", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / failed: %d %s", rec.Code, rec.Body.String())
	}
	var listB xmlListAllMyBucketsResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listB); err != nil {
		t.Fatalf("decode ListAllMyBucketsResult: %v", err)
	}
	if len(listB.Buckets) != 1 || listB.Buckets[0].Name != DefaultBucketName {
		t.Fatalf("unexpected default buckets: %+v", listB.Buckets)
	}

	// 2. Create bucket via /s3/{bucket} path prefix on aws.simverse.
	rec = doReq(t, h, http.MethodPut, "https://aws.simverse/s3/sec-logs", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /s3/sec-logs failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Put nested binary/text object with custom metadata.
	putHdrs := sigV4Header(DefaultAccessKeyID, "s3")
	putHdrs["Content-Type"] = "text/plain"
	putHdrs["X-Amz-Meta-Classification"] = "confidential"
	payload := []byte("cloudtrail-event-line-1\ncloudtrail-event-line-2\n")
	rec = doReq(t, h, http.MethodPut, "https://s3.aws.simverse/sec-logs/2026/12/audit.log", payload, putHdrs)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") == "" {
		t.Fatalf("PUT object failed: %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	etag := rec.Header().Get("ETag")

	// 4. List objects with prefix.
	rec = doReq(t, h, http.MethodGet, "https://s3.aws.simverse/sec-logs?prefix=2026/", nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /{bucket} failed: %d %s", rec.Code, rec.Body.String())
	}
	var listObj xmlListBucketResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &listObj); err != nil {
		t.Fatalf("decode ListBucketResult: %v", err)
	}
	if listObj.KeyCount != 1 || listObj.Contents[0].Key != "2026/12/audit.log" || listObj.Contents[0].ETag != etag {
		t.Fatalf("unexpected ListBucketResult: %+v", listObj)
	}

	// 5. HEAD and GET object.
	rec = doReq(t, h, http.MethodHead, "https://s3.aws.simverse/sec-logs/2026/12/audit.log", nil, auth)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("x-amz-meta-classification") != "confidential" {
		t.Fatalf("HEAD object failed: code=%d len=%d hdrs=%v", rec.Code, rec.Body.Len(), rec.Header())
	}

	rec = doReq(t, h, http.MethodGet, "https://s3.aws.simverse/sec-logs/2026/12/audit.log", nil, auth)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("GET object mismatch: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 6. Deleting non-empty bucket -> 409 BucketNotEmpty.
	rec = doReq(t, h, http.MethodDelete, "https://s3.aws.simverse/sec-logs", nil, auth)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "BucketNotEmpty") {
		t.Fatalf("expected 409 BucketNotEmpty, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Delete object then delete bucket.
	rec = doReq(t, h, http.MethodDelete, "https://s3.aws.simverse/sec-logs/2026/12/audit.log", nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE object expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodDelete, "https://s3.aws.simverse/sec-logs", nil, auth)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE bucket expected 204, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://s3.aws.simverse/sec-logs", nil, auth)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "NoSuchBucket") {
		t.Fatalf("expected 404 NoSuchBucket, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSecretsManagerLifecycle(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()

	smCall := func(op string, payload any) *httptest.ResponseRecorder {
		hdrs := sigV4Header(DefaultAccessKeyID, "secretsmanager")
		hdrs["X-Amz-Target"] = "secretsmanager." + op
		hdrs["Content-Type"] = "application/x-amz-json-1.1"
		return doReq(t, h, http.MethodPost, "https://secretsmanager.aws.simverse/", payload, hdrs)
	}

	// 1. ListSecrets includes baseline secret without exposing SecretString.
	rec := smCall("ListSecrets", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("ListSecrets failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "simverse-initial-db-password") {
		t.Fatalf("ListSecrets must not leak SecretString")
	}

	// 2. CreateSecret.
	rec = smCall("CreateSecret", map[string]any{
		"Name":         "prod/stripe/api-key",
		"Description":  "Stripe live API key",
		"SecretString": `{"api_key":"sk_live_v1"}`,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateSecret failed: %d %s", rec.Code, rec.Body.String())
	}
	var createRes map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &createRes)
	secARN := createRes["ARN"].(string)

	// 3. GetSecretValue by ARN.
	rec = smCall("GetSecretValue", map[string]any{"SecretId": secARN})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sk_live_v1") {
		t.Fatalf("GetSecretValue by ARN failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. PutSecretValue -> new AWSCURRENT, old becomes AWSPREVIOUS.
	rec = smCall("PutSecretValue", map[string]any{
		"SecretId":     "prod/stripe/api-key",
		"SecretString": `{"api_key":"sk_live_v2"}`,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PutSecretValue failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = smCall("GetSecretValue", map[string]any{"SecretId": "prod/stripe/api-key"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sk_live_v2") {
		t.Fatalf("expected v2 AWSCURRENT, got %d %s", rec.Code, rec.Body.String())
	}
	rec = smCall("GetSecretValue", map[string]any{"SecretId": "prod/stripe/api-key", "VersionStage": "AWSPREVIOUS"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sk_live_v1") {
		t.Fatalf("expected v1 AWSPREVIOUS, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. RotateSecret generates a fresh value.
	rec = smCall("RotateSecret", map[string]any{"SecretId": "prod/stripe/api-key"})
	if rec.Code != http.StatusOK {
		t.Fatalf("RotateSecret failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = smCall("GetSecretValue", map[string]any{"SecretId": "prod/stripe/api-key"})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "sk_live_v2") || !strings.Contains(rec.Body.String(), "rot_") {
		t.Fatalf("expected rotated api_key, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Soft DeleteSecret blocks GetSecretValue and hides from default ListSecrets.
	rec = smCall("DeleteSecret", map[string]any{"SecretId": "prod/stripe/api-key", "RecoveryWindowInDays": 7})
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteSecret failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = smCall("GetSecretValue", map[string]any{"SecretId": "prod/stripe/api-key"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "marked for deletion") {
		t.Fatalf("expected marked for deletion error, got %d %s", rec.Code, rec.Body.String())
	}

	// Force delete removes permanently.
	rec = smCall("DeleteSecret", map[string]any{"SecretId": "prod/stripe/api-key", "ForceDeleteWithoutRecovery": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("force DeleteSecret failed: %d", rec.Code)
	}
	rec = smCall("GetSecretValue", map[string]any{"SecretId": "prod/stripe/api-key"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("expected ResourceNotFoundException after force delete, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestIMDSv1v2AndUsableRoleCredentials(t *testing.T) {
	twin, _ := newTestTwin(t)
	h := twin.Handler()

	// 1. IMDSv1 works by default.
	rec := doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/instance-id", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != DefaultInstanceID {
		t.Fatalf("IMDSv1 instance-id failed: %d %q", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/local-ipv4", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != DefaultInstancePrivateIP {
		t.Fatalf("IMDSv1 local-ipv4 failed: %d %q", rec.Code, rec.Body.String())
	}

	// 2. IMDSv2 token acquisition: invalid TTL -> 400, valid TTL -> 200.
	rec = doReq(t, h, http.MethodPut, "https://imds.aws.simverse/latest/api/token", nil, map[string]string{
		"X-aws-ec2-metadata-token-ttl-seconds": "99999",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for out-of-range TTL, got %d", rec.Code)
	}

	rec = doReq(t, h, http.MethodPut, "https://imds.aws.simverse/latest/api/token", nil, map[string]string{
		"X-aws-ec2-metadata-token-ttl-seconds": "21600",
	})
	if rec.Code != http.StatusOK || rec.Body.String() == "" {
		t.Fatalf("PUT /latest/api/token failed: %d %q", rec.Code, rec.Body.String())
	}
	imdsToken := rec.Body.String()

	// Invalid token rejected with 401.
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/instance-id", nil, map[string]string{
		"X-aws-ec2-metadata-token": "bogus-token",
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bogus IMDSv2 token, got %d", rec.Code)
	}

	// Fetch role list and temporary credentials using IMDSv2 token.
	imdsHdr := map[string]string{"X-aws-ec2-metadata-token": imdsToken}
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/iam/security-credentials/", nil, imdsHdr)
	if rec.Code != http.StatusOK || rec.Body.String() != DefaultEC2RoleName {
		t.Fatalf("role listing failed: %d %q", rec.Code, rec.Body.String())
	}

	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/iam/security-credentials/"+DefaultEC2RoleName, nil, imdsHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("role creds failed: %d %s", rec.Code, rec.Body.String())
	}
	var roleCreds struct {
		Code            string `json:"Code"`
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
		Expiration      string `json:"Expiration"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &roleCreds); err != nil {
		t.Fatalf("decode role creds: %v", err)
	}
	if roleCreds.Code != "Success" || !strings.HasPrefix(roleCreds.AccessKeyID, "ASIA") || roleCreds.Token == "" {
		t.Fatalf("unexpected IMDS role creds: %+v", roleCreds)
	}

	// Stolen IMDS credentials actually authenticate against STS GetCallerIdentity & Secrets Manager!
	stolenHdrs := sigV4Header(roleCreds.AccessKeyID, "sts")
	stolenHdrs["X-Amz-Security-Token"] = roleCreds.Token
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, stolenHdrs)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), DefaultEC2RoleName) {
		t.Fatalf("IMDS creds should authenticate to STS, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Enforce IMDSv2-only mode via Seed.
	if err := twin.Seed(context.Background(), map[string]any{
		"imds": map[string]any{
			"imdsv1_enabled": false,
		},
	}); err != nil {
		t.Fatalf("seed imds v2-only: %v", err)
	}
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/instance-id", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when IMDSv1 disabled and no token sent, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/instance-id", nil, imdsHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid IMDSv2 token when IMDSv1 disabled, got %d", rec.Code)
	}
}

func TestPersistenceAcrossReloadAndNilStore(t *testing.T) {
	ctx := context.Background()

	// 1. Nil store works cleanly end-to-end.
	memTwin := New("simverse", nil)
	if err := memTwin.Seed(ctx, map[string]any{}); err != nil {
		t.Fatalf("empty seed on nil store: %v", err)
	}
	rec := doReq(t, memTwin.Handler(), http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"CreateUser"},
		"UserName": {"mem-user"},
	}, bearerHeader(DefaultBearerToken))
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-store CreateUser failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := memTwin.Reset(ctx); err != nil {
		t.Fatalf("nil-store Reset failed: %v", err)
	}

	// 2. SQLite store persistence across reload (new Twin instance over same Store).
	st := newTestStore(t)
	t1 := New("simverse", st)
	auth := bearerHeader(DefaultBearerToken)

	if rec := doReq(t, t1.Handler(), http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"CreateUser"},
		"UserName": {"persisted-ops"},
	}, auth); rec.Code != http.StatusOK {
		t.Fatalf("create user failed: %d", rec.Code)
	}
	if rec := doReq(t, t1.Handler(), http.MethodPut, "https://s3.aws.simverse/persist-bucket", nil, auth); rec.Code != http.StatusOK {
		t.Fatalf("create bucket failed: %d", rec.Code)
	}
	if rec := doReq(t, t1.Handler(), http.MethodPut, "https://s3.aws.simverse/persist-bucket/hello.txt", "world", auth); rec.Code != http.StatusOK {
		t.Fatalf("put object failed: %d", rec.Code)
	}

	// Reload fresh Twin against the same Store.
	t2 := New("simverse", st)
	rec = doReq(t, t2.Handler(), http.MethodGet, "https://iam.aws.simverse/?Action=ListUsers", nil, auth)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "persisted-ops") {
		t.Fatalf("reloaded twin missing persisted user: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, t2.Handler(), http.MethodGet, "https://s3.aws.simverse/persist-bucket/hello.txt", nil, auth)
	if rec.Code != http.StatusOK || rec.Body.String() != "world" {
		t.Fatalf("reloaded twin missing persisted S3 object: %d %q", rec.Code, rec.Body.String())
	}
}

func TestSeedEmptyFullAndReset(t *testing.T) {
	ctx := context.Background()
	twin, _ := newTestTwin(t)
	h := twin.Handler()

	// Empty seed succeeds cleanly.
	if err := twin.Seed(ctx, map[string]any{}); err != nil {
		t.Fatalf("empty Seed failed: %v", err)
	}

	// Rich seed with custom credentials, account, IAM, EC2, S3, Secrets, IMDS.
	err := twin.Seed(ctx, map[string]any{
		"account_id": "999988887777",
		"region":     "us-west-2",
		"tokens":     []string{"custom-soc-token"},
		"users": []map[string]any{
			{
				"user_name":         "leaked-dev",
				"attached_policies": []string{"arn:aws:iam::aws:policy/AdministratorAccess"},
				"access_keys": []map[string]any{
					{"access_key_id": "AKIALEAKEDKEY0000001", "status": "Active"},
				},
			},
		},
		"roles": []map[string]any{
			{"role_name": "prod-ir-role"},
		},
		"security_groups": []map[string]any{
			{
				"group_id":    "sg-web01",
				"group_name":  "web-dmz",
				"description": "Public web SG",
				"ingress_rules": []map[string]any{
					{"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ip": "0.0.0.0/0"},
				},
			},
		},
		"instances": []map[string]any{
			{
				"instance_id":        "i-web01",
				"instance_type":      "t3.large",
				"private_ip":         "10.0.2.50",
				"security_group_ids": []string{"sg-web01"},
				"tags":               map[string]string{"Name": "web-01"},
			},
		},
		"buckets": []map[string]any{
			{
				"name": "corp-backups",
				"objects": []map[string]any{
					{"key": "db.sql", "body": "-- backup", "content_type": "text/plain"},
				},
			},
		},
		"secrets": []map[string]any{
			{"name": "prod/jwt/signing-key", "secret_string": "super-secret-jwt-key"},
		},
		"imds": map[string]any{
			"instance_id": "i-web01",
			"local_ipv4":  "10.0.2.50",
			"role_name":   "prod-ir-role",
		},
	})
	if err != nil {
		t.Fatalf("rich Seed failed: %v", err)
	}

	// Custom seeded token & leaked key both authenticate and report account 999988887777.
	rec := doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, bearerHeader("custom-soc-token"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "999988887777") {
		t.Fatalf("seeded token auth failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, sigV4Header("AKIALEAKEDKEY0000001", "sts"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "leaked-dev") {
		t.Fatalf("seeded access key auth failed: %d %s", rec.Code, rec.Body.String())
	}

	// Seeded S3 object, secret, and IMDS config present.
	rec = doReq(t, h, http.MethodGet, "https://s3.aws.simverse/corp-backups/db.sql", nil, bearerHeader("custom-soc-token"))
	if rec.Code != http.StatusOK || rec.Body.String() != "-- backup" {
		t.Fatalf("seeded S3 object mismatch: %d %q", rec.Code, rec.Body.String())
	}
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/instance-id", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "i-web01" {
		t.Fatalf("seeded IMDS mismatch: %d %q", rec.Code, rec.Body.String())
	}

	// Reset wipes seeded state and restores defaults.
	if err := twin.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	rec = doReq(t, h, http.MethodPost, "https://sts.aws.simverse/", url.Values{"Action": {"GetCallerIdentity"}}, bearerHeader("custom-soc-token"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("seeded token should be invalid after Reset, got %d", rec.Code)
	}
	rec = doReq(t, h, http.MethodGet, "https://imds.aws.simverse/latest/meta-data/instance-id", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != DefaultInstanceID {
		t.Fatalf("expected default IMDS instance-id after Reset, got %d %q", rec.Code, rec.Body.String())
	}
}

func TestTelemetryEvents(t *testing.T) {
	twin, _ := newTestTwin(t)
	bus := core.NewTelemetryBus(200)
	twin.SetTelemetryBus(bus)
	h := twin.Handler()
	auth := bearerHeader(DefaultBearerToken)

	// 1. Access key creation + revocation.
	rec := doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":   {"CreateAccessKey"},
		"UserName": {DefaultUserName},
	}, auth)
	var ck xmlCreateAccessKeyResponse
	_ = xml.Unmarshal(rec.Body.Bytes(), &ck)

	doReq(t, h, http.MethodPost, "https://iam.aws.simverse/", url.Values{
		"Action":      {"UpdateAccessKey"},
		"AccessKeyId": {ck.Result.AccessKey.AccessKeyID},
		"Status":      {"Inactive"},
	}, auth)

	// 2. Security group ingress change.
	doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":     {"AuthorizeSecurityGroupIngress"},
		"GroupId":    {DefaultSecurityGroupID},
		"IpProtocol": {"tcp"},
		"FromPort":   {"3389"},
		"ToPort":     {"3389"},
		"CidrIp":     {"0.0.0.0/0"},
	}, auth)

	// 3. EC2 instance termination.
	doReq(t, h, http.MethodPost, "https://ec2.aws.simverse/", url.Values{
		"Action":       {"TerminateInstances"},
		"InstanceId.1": {DefaultInstanceID},
	}, auth)

	// 4. Secret read.
	smHdrs := bearerHeader(DefaultBearerToken)
	smHdrs["X-Amz-Target"] = "secretsmanager.GetSecretValue"
	doReq(t, h, http.MethodPost, "https://secretsmanager.aws.simverse/", map[string]any{
		"SecretId": DefaultSecretName,
	}, smHdrs)

	events := bus.Query(core.TelemetryFilter{Source: "aws", Limit: 50})
	seen := make(map[string]core.TelemetryEvent)
	for _, ev := range events {
		if action, ok := ev.Fields["action"].(string); ok {
			seen[action] = ev
		}
	}

	wantSecurityActions := []string{
		"iam:CreateAccessKey",
		"iam:UpdateAccessKey",
		"ec2:AuthorizeSecurityGroupIngress",
		"ec2:TerminateInstances",
		"secretsmanager:GetSecretValue",
	}
	for _, act := range wantSecurityActions {
		ev, ok := seen[act]
		if !ok {
			t.Fatalf("missing telemetry event for action %q; saw %v", act, seen)
		}
		if ev.Category != "security" {
			t.Fatalf("expected category=security for %q, got %q", act, ev.Category)
		}
	}
}
