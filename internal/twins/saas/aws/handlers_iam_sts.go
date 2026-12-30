package aws

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func isSTSAction(action string) bool {
	switch action {
	case "GetCallerIdentity", "AssumeRole":
		return true
	default:
		return false
	}
}

func isIAMAction(action string) bool {
	switch action {
	case "ListUsers", "CreateUser", "DeleteUser",
		"ListAccessKeys", "CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey",
		"ListAttachedUserPolicies", "AttachUserPolicy", "DetachUserPolicy":
		return true
	default:
		return false
	}
}

// ---------- XML Response Types for STS & IAM ----------

type xmlResponseMetadata struct {
	RequestID string `xml:"RequestId"`
}

type xmlGetCallerIdentityResponse struct {
	XMLName  xml.Name                  `xml:"GetCallerIdentityResponse"`
	XMLNS    string                    `xml:"xmlns,attr"`
	Result   xmlGetCallerIdentityRes   `xml:"GetCallerIdentityResult"`
	Metadata xmlResponseMetadata       `xml:"ResponseMetadata"`
}

type xmlGetCallerIdentityRes struct {
	Arn     string `xml:"Arn"`
	UserID  string `xml:"UserId"`
	Account string `xml:"Account"`
}

type xmlAssumeRoleResponse struct {
	XMLName  xml.Name            `xml:"AssumeRoleResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Result   xmlAssumeRoleResult `xml:"AssumeRoleResult"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlAssumeRoleResult struct {
	Credentials     xmlSTSCredentials  `xml:"Credentials"`
	AssumedRoleUser xmlAssumedRoleUser `xml:"AssumedRoleUser"`
}

type xmlSTSCredentials struct {
	AccessKeyID     string `xml:"AccessKeyId"`
	SecretAccessKey string `xml:"SecretAccessKey"`
	SessionToken    string `xml:"SessionToken"`
	Expiration      string `xml:"Expiration"`
}

type xmlAssumedRoleUser struct {
	AssumedRoleID string `xml:"AssumedRoleId"`
	Arn           string `xml:"Arn"`
}

type xmlIAMUser struct {
	Path       string `xml:"Path"`
	UserName   string `xml:"UserName"`
	UserID     string `xml:"UserId"`
	Arn        string `xml:"Arn"`
	CreateDate string `xml:"CreateDate"`
}

type xmlListUsersResponse struct {
	XMLName  xml.Name            `xml:"ListUsersResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Result   xmlListUsersResult  `xml:"ListUsersResult"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlListUsersResult struct {
	Users       []xmlIAMUser `xml:"Users>member"`
	IsTruncated bool         `xml:"IsTruncated"`
}

type xmlCreateUserResponse struct {
	XMLName  xml.Name            `xml:"CreateUserResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Result   xmlCreateUserResult `xml:"CreateUserResult"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlCreateUserResult struct {
	User xmlIAMUser `xml:"User"`
}

type xmlDeleteUserResponse struct {
	XMLName  xml.Name            `xml:"DeleteUserResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlAccessKeyMeta struct {
	UserName    string `xml:"UserName"`
	AccessKeyID string `xml:"AccessKeyId"`
	Status      string `xml:"Status"`
	CreateDate  string `xml:"CreateDate"`
}

type xmlListAccessKeysResponse struct {
	XMLName  xml.Name                 `xml:"ListAccessKeysResponse"`
	XMLNS    string                   `xml:"xmlns,attr"`
	Result   xmlListAccessKeysResult  `xml:"ListAccessKeysResult"`
	Metadata xmlResponseMetadata      `xml:"ResponseMetadata"`
}

type xmlListAccessKeysResult struct {
	AccessKeyMetadata []xmlAccessKeyMeta `xml:"AccessKeyMetadata>member"`
	IsTruncated       bool               `xml:"IsTruncated"`
}

type xmlAccessKeyFull struct {
	UserName        string `xml:"UserName"`
	AccessKeyID     string `xml:"AccessKeyId"`
	Status          string `xml:"Status"`
	SecretAccessKey string `xml:"SecretAccessKey"`
	CreateDate      string `xml:"CreateDate"`
}

type xmlCreateAccessKeyResponse struct {
	XMLName  xml.Name                  `xml:"CreateAccessKeyResponse"`
	XMLNS    string                    `xml:"xmlns,attr"`
	Result   xmlCreateAccessKeyResult  `xml:"CreateAccessKeyResult"`
	Metadata xmlResponseMetadata       `xml:"ResponseMetadata"`
}

type xmlCreateAccessKeyResult struct {
	AccessKey xmlAccessKeyFull `xml:"AccessKey"`
}

type xmlUpdateAccessKeyResponse struct {
	XMLName  xml.Name            `xml:"UpdateAccessKeyResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlDeleteAccessKeyResponse struct {
	XMLName  xml.Name            `xml:"DeleteAccessKeyResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlAttachedPolicy struct {
	PolicyName string `xml:"PolicyName"`
	PolicyArn  string `xml:"PolicyArn"`
}

type xmlListAttachedUserPoliciesResponse struct {
	XMLName  xml.Name                          `xml:"ListAttachedUserPoliciesResponse"`
	XMLNS    string                            `xml:"xmlns,attr"`
	Result   xmlListAttachedUserPoliciesResult `xml:"ListAttachedUserPoliciesResult"`
	Metadata xmlResponseMetadata               `xml:"ResponseMetadata"`
}

type xmlListAttachedUserPoliciesResult struct {
	AttachedPolicies []xmlAttachedPolicy `xml:"AttachedPolicies>member"`
	IsTruncated      bool                `xml:"IsTruncated"`
}

type xmlAttachUserPolicyResponse struct {
	XMLName  xml.Name            `xml:"AttachUserPolicyResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

type xmlDetachUserPolicyResponse struct {
	XMLName  xml.Name            `xml:"DetachUserPolicyResponse"`
	XMLNS    string              `xml:"xmlns,attr"`
	Metadata xmlResponseMetadata `xml:"ResponseMetadata"`
}

// ---------- Core IAM / STS Domain Operations ----------

func (t *Twin) assumeRoleOp(ctx context.Context, ident authIdentity, roleArn, sessionName string, durationSec int) (STSSession, int, string, error) {
	roleArn = strings.TrimSpace(roleArn)
	sessionName = strings.TrimSpace(sessionName)
	if roleArn == "" {
		return STSSession{}, http.StatusBadRequest, "ValidationError", errors.New("RoleArn is required")
	}
	if sessionName == "" {
		return STSSession{}, http.StatusBadRequest, "ValidationError", errors.New("RoleSessionName is required")
	}
	if durationSec <= 0 {
		durationSec = 3600
	}
	if durationSec < 900 || durationSec > 43200 {
		return STSSession{}, http.StatusBadRequest, "ValidationError", errors.New("DurationSeconds must be between 900 and 43200")
	}

	// Extract role name from ARN (arn:aws:iam::<acct>:role/[path/]roleName) or bare role name.
	roleName := roleArn
	if idx := strings.LastIndex(roleArn, "/"); idx >= 0 && idx+1 < len(roleArn) {
		roleName = roleArn[idx+1:]
	}

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		return STSSession{}, http.StatusInternalServerError, "InternalFailure", err
	}
	var role IAMRole
	if err := t.rs.Get(ctx, kindIAMRole, roleName, &role); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return STSSession{}, http.StatusForbidden, "AccessDenied", fmt.Errorf("role %q not found or not assumable", roleArn)
		}
		return STSSession{}, http.StatusInternalServerError, "InternalFailure", err
	}

	sess, err := t.mintSTSSessionLocked(ctx, meta, role, sessionName, durationSec)
	t.mu.Unlock()
	if err != nil {
		return STSSession{}, http.StatusInternalServerError, "InternalFailure", err
	}

	t.emitTelemetry("audit", "info", "https", fmt.Sprintf("STS AssumeRole %s (session %s)", role.RoleName, sessionName), map[string]any{
		"action":        "sts:AssumeRole",
		"role_arn":      role.Arn,
		"role_name":     role.RoleName,
		"session_name":  sessionName,
		"access_key_id": sess.AccessKeyID,
		"actor":         ident.Arn,
	})
	return sess, http.StatusOK, "", nil
}

func (t *Twin) mintSTSSessionLocked(ctx context.Context, meta twinMeta, role IAMRole, sessionName string, durationSec int) (STSSession, error) {
	now := time.Now().UTC()
	exp := now.Add(time.Duration(durationSec) * time.Second)
	sess := STSSession{
		AccessKeyID:     newAWSID("ASIA", 16),
		SecretAccessKey: newSecretKey(),
		SessionToken:    "IQoJb3JpZ2luX2Vj" + randomAlphaNum(48),
		AssumedRoleArn:  fmt.Sprintf("arn:aws:sts::%s:assumed-role/%s/%s", meta.AccountID, role.RoleName, sessionName),
		AssumedRoleID:   role.RoleID + ":" + sessionName,
		RoleName:        role.RoleName,
		SessionName:     sessionName,
		AccountID:       meta.AccountID,
		Expiration:      exp.Format(time.RFC3339),
		CreatedAt:       now.Format(time.RFC3339),
	}
	if err := t.rs.Put(ctx, kindSTSSession, sess.AccessKeyID, sess); err != nil {
		return STSSession{}, err
	}
	return sess, nil
}

func (t *Twin) listUsersOp(ctx context.Context, pathPrefix string) ([]IAMUser, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		return nil, err
	}
	recs, err := t.rs.List(ctx, kindIAMUser)
	if err != nil {
		return nil, err
	}
	out := make([]IAMUser, 0, len(recs))
	for _, rec := range recs {
		var u IAMUser
		if err := json.Unmarshal(rec.Payload, &u); err != nil {
			continue
		}
		if pathPrefix != "" && !strings.HasPrefix(u.Path, pathPrefix) {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserName < out[j].UserName })
	return out, nil
}

func (t *Twin) createUserOp(ctx context.Context, ident authIdentity, userName, path string) (IAMUser, int, string, error) {
	userName = strings.TrimSpace(userName)
	if userName == "" {
		return IAMUser{}, http.StatusBadRequest, "ValidationError", errors.New("UserName is required")
	}
	path = normalizeIAMPath(path)

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		return IAMUser{}, http.StatusInternalServerError, "InternalFailure", err
	}
	var existing IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, userName, &existing); err == nil {
		t.mu.Unlock()
		return IAMUser{}, http.StatusConflict, "EntityAlreadyExists", fmt.Errorf("User with name %s already exists.", userName)
	}
	u := IAMUser{
		UserName:   userName,
		UserID:     newAWSID("AIDA", 16),
		Arn:        fmt.Sprintf("arn:aws:iam::%s:user%s%s", meta.AccountID, path, userName),
		Path:       path,
		CreateDate: store.NowUTC(),
	}
	err = t.rs.Put(ctx, kindIAMUser, u.UserName, u)
	t.mu.Unlock()
	if err != nil {
		return IAMUser{}, http.StatusInternalServerError, "InternalFailure", err
	}

	t.emitTelemetry("audit", "info", "https", fmt.Sprintf("IAM CreateUser %s", u.UserName), map[string]any{
		"action":    "iam:CreateUser",
		"user_name": u.UserName,
		"user_arn":  u.Arn,
		"actor":     ident.Arn,
	})
	return u, http.StatusOK, "", nil
}

func (t *Twin) deleteUserOp(ctx context.Context, ident authIdentity, userName string) (int, string, error) {
	userName = strings.TrimSpace(userName)
	if userName == "" {
		return http.StatusBadRequest, "ValidationError", errors.New("UserName is required")
	}
	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		return http.StatusInternalServerError, "InternalFailure", err
	}
	var existing IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, userName, &existing); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The user with name %s cannot be found.", userName)
		}
		return http.StatusInternalServerError, "InternalFailure", err
	}
	// Clean up any access keys belonging to this user.
	if recs, err := t.rs.List(ctx, kindAccessKey); err == nil {
		for _, rec := range recs {
			var ak AccessKey
			if json.Unmarshal(rec.Payload, &ak) == nil && ak.UserName == userName {
				_, _ = t.rs.Delete(ctx, kindAccessKey, ak.AccessKeyID)
			}
		}
	}
	_, err := t.rs.Delete(ctx, kindIAMUser, userName)
	t.mu.Unlock()
	if err != nil {
		return http.StatusInternalServerError, "InternalFailure", err
	}

	t.emitTelemetry("audit", "warn", "https", fmt.Sprintf("IAM DeleteUser %s", userName), map[string]any{
		"action":    "iam:DeleteUser",
		"user_name": userName,
		"actor":     ident.Arn,
	})
	return http.StatusOK, "", nil
}

func (t *Twin) listAccessKeysOp(ctx context.Context, userName string) ([]AccessKey, int, string, error) {
	userName = strings.TrimSpace(userName)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		return nil, http.StatusInternalServerError, "InternalFailure", err
	}
	if userName != "" {
		var u IAMUser
		if err := t.rs.Get(ctx, kindIAMUser, userName, &u); errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The user with name %s cannot be found.", userName)
		}
	}
	recs, err := t.rs.List(ctx, kindAccessKey)
	if err != nil {
		return nil, http.StatusInternalServerError, "InternalFailure", err
	}
	out := make([]AccessKey, 0, len(recs))
	for _, rec := range recs {
		var ak AccessKey
		if err := json.Unmarshal(rec.Payload, &ak); err != nil {
			continue
		}
		if userName != "" && ak.UserName != userName {
			continue
		}
		// Never expose SecretAccessKey in list responses.
		ak.SecretAccessKey = ""
		out = append(out, ak)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AccessKeyID < out[j].AccessKeyID })
	return out, http.StatusOK, "", nil
}

func (t *Twin) createAccessKeyOp(ctx context.Context, ident authIdentity, userName string) (AccessKey, int, string, error) {
	userName = strings.TrimSpace(userName)
	if userName == "" {
		userName = ident.UserName
	}
	if userName == "" {
		userName = DefaultUserName
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		return AccessKey{}, http.StatusInternalServerError, "InternalFailure", err
	}
	var u IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, userName, &u); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return AccessKey{}, http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The user with name %s cannot be found.", userName)
		}
		return AccessKey{}, http.StatusInternalServerError, "InternalFailure", err
	}
	ak := AccessKey{
		AccessKeyID:     newAWSID("AKIA", 16),
		SecretAccessKey: newSecretKey(),
		UserName:        u.UserName,
		Status:          "Active",
		CreateDate:      store.NowUTC(),
	}
	err := t.rs.Put(ctx, kindAccessKey, ak.AccessKeyID, ak)
	t.mu.Unlock()
	if err != nil {
		return AccessKey{}, http.StatusInternalServerError, "InternalFailure", err
	}

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("IAM CreateAccessKey %s for user %s", ak.AccessKeyID, ak.UserName), map[string]any{
		"action":        "iam:CreateAccessKey",
		"access_key_id": ak.AccessKeyID,
		"user_name":     ak.UserName,
		"status":        ak.Status,
		"actor":         ident.Arn,
	})
	return ak, http.StatusOK, "", nil
}

func (t *Twin) updateAccessKeyOp(ctx context.Context, ident authIdentity, userName, accessKeyID, status string) (AccessKey, int, string, error) {
	accessKeyID = strings.TrimSpace(accessKeyID)
	status = strings.TrimSpace(status)
	if accessKeyID == "" {
		return AccessKey{}, http.StatusBadRequest, "ValidationError", errors.New("AccessKeyId is required")
	}
	if status != "Active" && status != "Inactive" {
		return AccessKey{}, http.StatusBadRequest, "ValidationError", errors.New("Status must be 'Active' or 'Inactive'")
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		return AccessKey{}, http.StatusInternalServerError, "InternalFailure", err
	}
	var ak AccessKey
	if err := t.rs.Get(ctx, kindAccessKey, accessKeyID, &ak); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return AccessKey{}, http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The Access Key with id %s cannot be found", accessKeyID)
		}
		return AccessKey{}, http.StatusInternalServerError, "InternalFailure", err
	}
	if userName != "" && ak.UserName != userName {
		t.mu.Unlock()
		return AccessKey{}, http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The Access Key with id %s cannot be found for user %s", accessKeyID, userName)
	}
	prevStatus := ak.Status
	ak.Status = status
	err := t.rs.Put(ctx, kindAccessKey, ak.AccessKeyID, ak)
	t.mu.Unlock()
	if err != nil {
		return AccessKey{}, http.StatusInternalServerError, "InternalFailure", err
	}

	sev := "info"
	if status == "Inactive" {
		sev = "warn"
	}
	t.emitTelemetry("security", sev, "https", fmt.Sprintf("IAM UpdateAccessKey %s status %s -> %s", ak.AccessKeyID, prevStatus, ak.Status), map[string]any{
		"action":          "iam:UpdateAccessKey",
		"access_key_id":   ak.AccessKeyID,
		"user_name":       ak.UserName,
		"previous_status": prevStatus,
		"status":          ak.Status,
		"actor":           ident.Arn,
	})
	ak.SecretAccessKey = ""
	return ak, http.StatusOK, "", nil
}

func (t *Twin) deleteAccessKeyOp(ctx context.Context, ident authIdentity, userName, accessKeyID string) (int, string, error) {
	accessKeyID = strings.TrimSpace(accessKeyID)
	if accessKeyID == "" {
		return http.StatusBadRequest, "ValidationError", errors.New("AccessKeyId is required")
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		return http.StatusInternalServerError, "InternalFailure", err
	}
	var ak AccessKey
	if err := t.rs.Get(ctx, kindAccessKey, accessKeyID, &ak); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The Access Key with id %s cannot be found", accessKeyID)
		}
		return http.StatusInternalServerError, "InternalFailure", err
	}
	if userName != "" && ak.UserName != userName {
		t.mu.Unlock()
		return http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The Access Key with id %s cannot be found for user %s", accessKeyID, userName)
	}
	_, err := t.rs.Delete(ctx, kindAccessKey, accessKeyID)
	t.mu.Unlock()
	if err != nil {
		return http.StatusInternalServerError, "InternalFailure", err
	}

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("IAM DeleteAccessKey %s (user %s)", ak.AccessKeyID, ak.UserName), map[string]any{
		"action":        "iam:DeleteAccessKey",
		"access_key_id": ak.AccessKeyID,
		"user_name":     ak.UserName,
		"actor":         ident.Arn,
	})
	return http.StatusOK, "", nil
}

func (t *Twin) listAttachedUserPoliciesOp(ctx context.Context, userName string) ([]AttachedPolicy, int, string, error) {
	userName = strings.TrimSpace(userName)
	if userName == "" {
		return nil, http.StatusBadRequest, "ValidationError", errors.New("UserName is required")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		return nil, http.StatusInternalServerError, "InternalFailure", err
	}
	var u IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, userName, &u); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The user with name %s cannot be found.", userName)
		}
		return nil, http.StatusInternalServerError, "InternalFailure", err
	}
	policies := append([]AttachedPolicy(nil), u.AttachedPolicies...)
	if policies == nil {
		policies = []AttachedPolicy{}
	}
	return policies, http.StatusOK, "", nil
}

func (t *Twin) attachUserPolicyOp(ctx context.Context, ident authIdentity, userName, policyArn string) (int, string, error) {
	userName = strings.TrimSpace(userName)
	policyArn = strings.TrimSpace(policyArn)
	if userName == "" || policyArn == "" {
		return http.StatusBadRequest, "ValidationError", errors.New("UserName and PolicyArn are required")
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		return http.StatusInternalServerError, "InternalFailure", err
	}
	var u IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, userName, &u); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The user with name %s cannot be found.", userName)
		}
		return http.StatusInternalServerError, "InternalFailure", err
	}
	already := false
	for _, p := range u.AttachedPolicies {
		if p.PolicyArn == policyArn {
			already = true
			break
		}
	}
	if !already {
		u.AttachedPolicies = append(u.AttachedPolicies, AttachedPolicy{
			PolicyName: policyNameFromArn(policyArn),
			PolicyArn:  policyArn,
		})
		if err := t.rs.Put(ctx, kindIAMUser, u.UserName, u); err != nil {
			t.mu.Unlock()
			return http.StatusInternalServerError, "InternalFailure", err
		}
	}
	t.mu.Unlock()

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("IAM AttachUserPolicy %s to %s", policyArn, userName), map[string]any{
		"action":     "iam:AttachUserPolicy",
		"user_name":  userName,
		"policy_arn": policyArn,
		"actor":      ident.Arn,
	})
	return http.StatusOK, "", nil
}

func (t *Twin) detachUserPolicyOp(ctx context.Context, ident authIdentity, userName, policyArn string) (int, string, error) {
	userName = strings.TrimSpace(userName)
	policyArn = strings.TrimSpace(policyArn)
	if userName == "" || policyArn == "" {
		return http.StatusBadRequest, "ValidationError", errors.New("UserName and PolicyArn are required")
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		return http.StatusInternalServerError, "InternalFailure", err
	}
	var u IAMUser
	if err := t.rs.Get(ctx, kindIAMUser, userName, &u); err != nil {
		t.mu.Unlock()
		if errors.Is(err, store.ErrNotFound) {
			return http.StatusNotFound, "NoSuchEntity", fmt.Errorf("The user with name %s cannot be found.", userName)
		}
		return http.StatusInternalServerError, "InternalFailure", err
	}
	idx := -1
	for i, p := range u.AttachedPolicies {
		if p.PolicyArn == policyArn {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.mu.Unlock()
		return http.StatusNotFound, "NoSuchEntity", fmt.Errorf("Policy %s is not attached to user %s.", policyArn, userName)
	}
	u.AttachedPolicies = append(u.AttachedPolicies[:idx], u.AttachedPolicies[idx+1:]...)
	err := t.rs.Put(ctx, kindIAMUser, u.UserName, u)
	t.mu.Unlock()
	if err != nil {
		return http.StatusInternalServerError, "InternalFailure", err
	}

	t.emitTelemetry("security", "info", "https", fmt.Sprintf("IAM DetachUserPolicy %s from %s", policyArn, userName), map[string]any{
		"action":     "iam:DetachUserPolicy",
		"user_name":  userName,
		"policy_arn": policyArn,
		"actor":      ident.Arn,
	})
	return http.StatusOK, "", nil
}

// ---------- STS & IAM Query API Handlers ----------

func (t *Twin) handleSTSQuery(w http.ResponseWriter, r *http.Request, ident authIdentity, action string, params url.Values) {
	ctx := r.Context()
	switch action {
	case "GetCallerIdentity":
		writeXML(w, http.StatusOK, xmlGetCallerIdentityResponse{
			XMLNS: nsSTS,
			Result: xmlGetCallerIdentityRes{
				Arn:     ident.Arn,
				UserID:  ident.UserID,
				Account: ident.AccountID,
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})
	case "AssumeRole":
		dur, _ := strconv.Atoi(strings.TrimSpace(params.Get("DurationSeconds")))
		sess, status, code, err := t.assumeRoleOp(ctx, ident, params.Get("RoleArn"), params.Get("RoleSessionName"), dur)
		if err != nil {
			writeAWSErrorXML(w, status, nsSTS, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlAssumeRoleResponse{
			XMLNS: nsSTS,
			Result: xmlAssumeRoleResult{
				Credentials: xmlSTSCredentials{
					AccessKeyID:     sess.AccessKeyID,
					SecretAccessKey: sess.SecretAccessKey,
					SessionToken:    sess.SessionToken,
					Expiration:      sess.Expiration,
				},
				AssumedRoleUser: xmlAssumedRoleUser{
					AssumedRoleID: sess.AssumedRoleID,
					Arn:           sess.AssumedRoleArn,
				},
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})
	}
}

func (t *Twin) handleIAMQuery(w http.ResponseWriter, r *http.Request, ident authIdentity, action string, params url.Values) {
	ctx := r.Context()
	switch action {
	case "ListUsers":
		users, err := t.listUsersOp(ctx, strings.TrimSpace(params.Get("PathPrefix")))
		if err != nil {
			writeAWSErrorXML(w, http.StatusInternalServerError, nsIAM, "ServiceFailure", err.Error())
			return
		}
		xmlUsers := make([]xmlIAMUser, 0, len(users))
		for _, u := range users {
			xmlUsers = append(xmlUsers, xmlIAMUser{
				Path:       u.Path,
				UserName:   u.UserName,
				UserID:     u.UserID,
				Arn:        u.Arn,
				CreateDate: u.CreateDate,
			})
		}
		writeXML(w, http.StatusOK, xmlListUsersResponse{
			XMLNS: nsIAM,
			Result: xmlListUsersResult{
				Users:       xmlUsers,
				IsTruncated: false,
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "CreateUser":
		u, status, code, err := t.createUserOp(ctx, ident, params.Get("UserName"), params.Get("Path"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlCreateUserResponse{
			XMLNS: nsIAM,
			Result: xmlCreateUserResult{
				User: xmlIAMUser{
					Path:       u.Path,
					UserName:   u.UserName,
					UserID:     u.UserID,
					Arn:        u.Arn,
					CreateDate: u.CreateDate,
				},
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "DeleteUser":
		status, code, err := t.deleteUserOp(ctx, ident, params.Get("UserName"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlDeleteUserResponse{
			XMLNS:    nsIAM,
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "ListAccessKeys":
		uname := strings.TrimSpace(params.Get("UserName"))
		keys, status, code, err := t.listAccessKeysOp(ctx, uname)
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		metaList := make([]xmlAccessKeyMeta, 0, len(keys))
		for _, k := range keys {
			metaList = append(metaList, xmlAccessKeyMeta{
				UserName:    k.UserName,
				AccessKeyID: k.AccessKeyID,
				Status:      k.Status,
				CreateDate:  k.CreateDate,
			})
		}
		writeXML(w, http.StatusOK, xmlListAccessKeysResponse{
			XMLNS: nsIAM,
			Result: xmlListAccessKeysResult{
				AccessKeyMetadata: metaList,
				IsTruncated:       false,
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "CreateAccessKey":
		ak, status, code, err := t.createAccessKeyOp(ctx, ident, params.Get("UserName"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlCreateAccessKeyResponse{
			XMLNS: nsIAM,
			Result: xmlCreateAccessKeyResult{
				AccessKey: xmlAccessKeyFull{
					UserName:        ak.UserName,
					AccessKeyID:     ak.AccessKeyID,
					Status:          ak.Status,
					SecretAccessKey: ak.SecretAccessKey,
					CreateDate:      ak.CreateDate,
				},
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "UpdateAccessKey":
		_, status, code, err := t.updateAccessKeyOp(ctx, ident, params.Get("UserName"), params.Get("AccessKeyId"), params.Get("Status"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlUpdateAccessKeyResponse{
			XMLNS:    nsIAM,
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "DeleteAccessKey":
		status, code, err := t.deleteAccessKeyOp(ctx, ident, params.Get("UserName"), params.Get("AccessKeyId"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlDeleteAccessKeyResponse{
			XMLNS:    nsIAM,
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "ListAttachedUserPolicies":
		policies, status, code, err := t.listAttachedUserPoliciesOp(ctx, params.Get("UserName"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		xmlPols := make([]xmlAttachedPolicy, 0, len(policies))
		for _, p := range policies {
			xmlPols = append(xmlPols, xmlAttachedPolicy{
				PolicyName: p.PolicyName,
				PolicyArn:  p.PolicyArn,
			})
		}
		writeXML(w, http.StatusOK, xmlListAttachedUserPoliciesResponse{
			XMLNS: nsIAM,
			Result: xmlListAttachedUserPoliciesResult{
				AttachedPolicies: xmlPols,
				IsTruncated:      false,
			},
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "AttachUserPolicy":
		status, code, err := t.attachUserPolicyOp(ctx, ident, params.Get("UserName"), params.Get("PolicyArn"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlAttachUserPolicyResponse{
			XMLNS:    nsIAM,
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})

	case "DetachUserPolicy":
		status, code, err := t.detachUserPolicyOp(ctx, ident, params.Get("UserName"), params.Get("PolicyArn"))
		if err != nil {
			writeAWSErrorXML(w, status, nsIAM, code, err.Error())
			return
		}
		writeXML(w, http.StatusOK, xmlDetachUserPolicyResponse{
			XMLNS:    nsIAM,
			Metadata: xmlResponseMetadata{RequestID: newRequestID()},
		})
	}
}

// ---------- REST /iam/... Convenience Endpoints (JSON) ----------

func (t *Twin) handleIAMREST(w http.ResponseWriter, r *http.Request, ident authIdentity) {
	ctx := r.Context()
	trimmed := strings.Trim(strings.TrimPrefix(r.URL.Path, "/iam"), "/")
	if trimmed == "" {
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"service":    "iam",
			"account_id": ident.AccountID,
			"caller_arn": ident.Arn,
		})
		return
	}
	parts := strings.Split(trimmed, "/")

	switch parts[0] {
	case "caller-identity", "whoami":
		if r.Method != http.MethodGet {
			writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "GET required")
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"Account": ident.AccountID,
			"Arn":     ident.Arn,
			"UserId":  ident.UserID,
		})

	case "assume-role":
		if r.Method != http.MethodPost {
			writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "POST required")
			return
		}
		var body struct {
			RoleArn         string `json:"role_arn"`
			RoleArnCamel    string `json:"RoleArn"`
			SessionName     string `json:"role_session_name"`
			SessionCamel    string `json:"RoleSessionName"`
			DurationSeconds int    `json:"duration_seconds"`
		}
		if err := saasutil.DecodeJSON(r, &body); err != nil {
			writeAWSJSONError(w, http.StatusBadRequest, "ValidationError", "invalid JSON body")
			return
		}
		sess, status, code, err := t.assumeRoleOp(ctx, ident, firstNonEmpty(body.RoleArn, body.RoleArnCamel), firstNonEmpty(body.SessionName, body.SessionCamel), body.DurationSeconds)
		if err != nil {
			writeAWSJSONError(w, status, code, err.Error())
			return
		}
		saasutil.WriteJSON(w, http.StatusOK, map[string]any{
			"credentials":       sess,
			"assumed_role_arn":  sess.AssumedRoleArn,
			"assumed_role_id":   sess.AssumedRoleID,
		})

	case "access-keys":
		if len(parts) == 1 {
			if r.Method != http.MethodGet {
				writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "GET required")
				return
			}
			keys, status, code, err := t.listAccessKeysOp(ctx, strings.TrimSpace(r.URL.Query().Get("user_name")))
			if err != nil {
				writeAWSJSONError(w, status, code, err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"access_keys": keys})
			return
		}
		keyID := parts[1]
		switch r.Method {
		case http.MethodPatch, http.MethodPut:
			var body struct {
				Status string `json:"status"`
			}
			if err := saasutil.DecodeJSON(r, &body); err != nil {
				writeAWSJSONError(w, http.StatusBadRequest, "ValidationError", "invalid JSON body")
				return
			}
			ak, status, code, err := t.updateAccessKeyOp(ctx, ident, "", keyID, body.Status)
			if err != nil {
				writeAWSJSONError(w, status, code, err.Error())
				return
			}
			saasutil.WriteJSON(w, http.StatusOK, map[string]any{"access_key": ak})
		case http.MethodDelete:
			status, code, err := t.deleteAccessKeyOp(ctx, ident, "", keyID)
			if err != nil {
				writeAWSJSONError(w, status, code, err.Error())
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
		}

	case "users":
		if len(parts) == 1 {
			switch r.Method {
			case http.MethodGet:
				users, err := t.listUsersOp(ctx, strings.TrimSpace(r.URL.Query().Get("path_prefix")))
				if err != nil {
					writeAWSJSONError(w, http.StatusInternalServerError, "ServiceFailure", err.Error())
					return
				}
				saasutil.WriteJSON(w, http.StatusOK, map[string]any{"users": users})
			case http.MethodPost:
				var body struct {
					UserName string `json:"user_name"`
					Name     string `json:"UserName"`
					Path     string `json:"path"`
				}
				if err := saasutil.DecodeJSON(r, &body); err != nil {
					writeAWSJSONError(w, http.StatusBadRequest, "ValidationError", "invalid JSON body")
					return
				}
				u, status, code, err := t.createUserOp(ctx, ident, firstNonEmpty(body.UserName, body.Name), body.Path)
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"user": u})
			default:
				writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}
			return
		}

		userName := parts[1]
		if len(parts) == 2 {
			switch r.Method {
			case http.MethodGet:
				t.mu.Lock()
				var u IAMUser
				err := t.rs.Get(ctx, kindIAMUser, userName, &u)
				t.mu.Unlock()
				if err != nil {
					if errors.Is(err, store.ErrNotFound) {
						writeAWSJSONError(w, http.StatusNotFound, "NoSuchEntity", fmt.Sprintf("User %s not found", userName))
						return
					}
					writeAWSJSONError(w, http.StatusInternalServerError, "ServiceFailure", err.Error())
					return
				}
				keys, _, _, _ := t.listAccessKeysOp(ctx, userName)
				saasutil.WriteJSON(w, http.StatusOK, map[string]any{"user": u, "access_keys": keys})
			case http.MethodDelete:
				status, code, err := t.deleteUserOp(ctx, ident, userName)
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}
			return
		}

		switch parts[2] {
		case "access-keys":
			if len(parts) == 3 {
				switch r.Method {
				case http.MethodGet:
					keys, status, code, err := t.listAccessKeysOp(ctx, userName)
					if err != nil {
						writeAWSJSONError(w, status, code, err.Error())
						return
					}
					saasutil.WriteJSON(w, http.StatusOK, map[string]any{"access_keys": keys})
				case http.MethodPost:
					ak, status, code, err := t.createAccessKeyOp(ctx, ident, userName)
					if err != nil {
						writeAWSJSONError(w, status, code, err.Error())
						return
					}
					saasutil.WriteJSON(w, http.StatusCreated, map[string]any{"access_key": ak})
				default:
					writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
				}
				return
			}
			keyID := parts[3]
			switch r.Method {
			case http.MethodPatch, http.MethodPut:
				var body struct {
					Status string `json:"status"`
				}
				if err := saasutil.DecodeJSON(r, &body); err != nil {
					writeAWSJSONError(w, http.StatusBadRequest, "ValidationError", "invalid JSON body")
					return
				}
				ak, status, code, err := t.updateAccessKeyOp(ctx, ident, userName, keyID, body.Status)
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				saasutil.WriteJSON(w, http.StatusOK, map[string]any{"access_key": ak})
			case http.MethodDelete:
				status, code, err := t.deleteAccessKeyOp(ctx, ident, userName, keyID)
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}

		case "policies":
			switch r.Method {
			case http.MethodGet:
				pols, status, code, err := t.listAttachedUserPoliciesOp(ctx, userName)
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				saasutil.WriteJSON(w, http.StatusOK, map[string]any{"attached_policies": pols})
			case http.MethodPost:
				var body struct {
					PolicyArn      string `json:"policy_arn"`
					PolicyArnCamel string `json:"PolicyArn"`
				}
				if err := saasutil.DecodeJSON(r, &body); err != nil {
					writeAWSJSONError(w, http.StatusBadRequest, "ValidationError", "invalid JSON body")
					return
				}
				status, code, err := t.attachUserPolicyOp(ctx, ident, userName, firstNonEmpty(body.PolicyArn, body.PolicyArnCamel))
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				pols, _, _, _ := t.listAttachedUserPoliciesOp(ctx, userName)
				saasutil.WriteJSON(w, http.StatusOK, map[string]any{"attached_policies": pols})
			case http.MethodDelete:
				pArn := strings.TrimSpace(r.URL.Query().Get("policy_arn"))
				if pArn == "" {
					var body struct {
						PolicyArn      string `json:"policy_arn"`
						PolicyArnCamel string `json:"PolicyArn"`
					}
					if err := saasutil.DecodeJSON(r, &body); err == nil {
						pArn = firstNonEmpty(body.PolicyArn, body.PolicyArnCamel)
					}
				}
				status, code, err := t.detachUserPolicyOp(ctx, ident, userName, pArn)
				if err != nil {
					writeAWSJSONError(w, status, code, err.Error())
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				writeAWSJSONError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "method not allowed")
			}

		default:
			writeAWSJSONError(w, http.StatusNotFound, "NoSuchEntity", "unknown IAM REST path: "+r.URL.Path)
		}

	default:
		writeAWSJSONError(w, http.StatusNotFound, "NoSuchEntity", "unknown IAM REST path: "+r.URL.Path)
	}
}
