package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

// ---------- AWS Secrets Manager JSON RPC 1.1 Handler ----------

func (t *Twin) handleSecretsManager(w http.ResponseWriter, r *http.Request, ident authIdentity) {
	if r.Method != http.MethodPost {
		writeAWSJSONError(w, http.StatusMethodNotAllowed, "InvalidRequestException", "Secrets Manager requires HTTP POST")
		return
	}

	target := strings.TrimSpace(r.Header.Get("X-Amz-Target"))
	op := ""
	if idx := strings.LastIndex(target, "."); idx >= 0 && idx+1 < len(target) {
		op = target[idx+1:]
	} else if strings.HasPrefix(r.URL.Path, "/secretsmanager/") {
		op = strings.Trim(strings.TrimPrefix(r.URL.Path, "/secretsmanager/"), "/")
	}
	if op == "" {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "Missing X-Amz-Target header (expected secretsmanager.<Operation>)")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", err.Error())
		return
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		body = []byte("{}")
	}

	ctx := r.Context()
	switch op {
	case "ListSecrets":
		t.smListSecrets(w, ctx, body)
	case "GetSecretValue":
		t.smGetSecretValue(w, ctx, ident, body)
	case "CreateSecret":
		t.smCreateSecret(w, ctx, ident, body)
	case "PutSecretValue":
		t.smPutSecretValue(w, ctx, ident, body)
	case "RotateSecret":
		t.smRotateSecret(w, ctx, ident, body)
	case "DeleteSecret":
		t.smDeleteSecret(w, ctx, ident, body)
	default:
		writeAWSJSONError(w, http.StatusBadRequest, "UnknownOperationException", "Unknown Secrets Manager operation: "+op)
	}
}

func writeSecretsJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("x-amzn-RequestId", newRequestID())
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func (t *Twin) findSecretLocked(ctx context.Context, secretID string) (SecretRecord, error) {
	secretID = strings.TrimSpace(secretID)
	if secretID == "" {
		return SecretRecord{}, store.ErrNotFound
	}
	var rec SecretRecord
	if err := t.rs.Get(ctx, kindSecret, secretID, &rec); err == nil {
		return rec, nil
	}
	// Fallback: search by ARN.
	recs, err := t.rs.List(ctx, kindSecret)
	if err != nil {
		return SecretRecord{}, err
	}
	for _, r := range recs {
		var s SecretRecord
		if json.Unmarshal(r.Payload, &s) == nil && (s.ARN == secretID || s.Name == secretID) {
			return s, nil
		}
	}
	return SecretRecord{}, store.ErrNotFound
}

func (t *Twin) smListSecrets(w http.ResponseWriter, ctx context.Context, body []byte) {
	var req struct {
		MaxResults             int  `json:"MaxResults"`
		IncludePlannedDeletion bool `json:"IncludePlannedDeletion"`
	}
	_ = json.Unmarshal(body, &req)

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}
	recs, err := t.rs.List(ctx, kindSecret)
	t.mu.Unlock()
	if err != nil {
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}

	items := make([]map[string]any, 0, len(recs))
	var parsed []SecretRecord
	for _, r := range recs {
		var s SecretRecord
		if json.Unmarshal(r.Payload, &s) == nil {
			if s.DeletedDate > 0 && !req.IncludePlannedDeletion {
				continue
			}
			parsed = append(parsed, s)
		}
	}
	sort.Slice(parsed, func(i, j int) bool { return parsed[i].Name < parsed[j].Name })
	if req.MaxResults > 0 && len(parsed) > req.MaxResults {
		parsed = parsed[:req.MaxResults]
	}

	for _, s := range parsed {
		vMap := make(map[string][]string, len(s.Versions))
		for _, v := range s.Versions {
			vMap[v.VersionID] = v.VersionStages
		}
		tags := make([]map[string]string, 0, len(s.Tags))
		for k, v := range s.Tags {
			tags = append(tags, map[string]string{"Key": k, "Value": v})
		}
		entry := map[string]any{
			"ARN":                    s.ARN,
			"Name":                   s.Name,
			"Description":            s.Description,
			"CreatedDate":            s.CreatedDate,
			"LastChangedDate":        s.LastChangedDate,
			"SecretVersionsToStages": vMap,
			"Tags":                   tags,
		}
		if s.LastAccessedDate > 0 {
			entry["LastAccessedDate"] = s.LastAccessedDate
		}
		if s.LastRotatedDate > 0 {
			entry["LastRotatedDate"] = s.LastRotatedDate
		}
		if s.DeletedDate > 0 {
			entry["DeletedDate"] = s.DeletedDate
		}
		items = append(items, entry)
	}

	writeSecretsJSON(w, map[string]any{
		"SecretList": items,
	})
}

func (t *Twin) smGetSecretValue(w http.ResponseWriter, ctx context.Context, ident authIdentity, body []byte) {
	var req struct {
		SecretID     string `json:"SecretId"`
		VersionID    string `json:"VersionId"`
		VersionStage string `json:"VersionStage"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "malformed JSON request")
		return
	}
	if strings.TrimSpace(req.SecretID) == "" {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidParameterException", "SecretId is required")
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}
	sec, err := t.findSecretLocked(ctx, req.SecretID)
	if err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
		return
	}
	if sec.DeletedDate > 0 {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "You can't perform this operation on the secret because it was marked for deletion.")
		return
	}

	wantStage := strings.TrimSpace(req.VersionStage)
	if wantStage == "" && strings.TrimSpace(req.VersionID) == "" {
		wantStage = "AWSCURRENT"
	}

	var matched *SecretVersion
	for i := range sec.Versions {
		v := &sec.Versions[i]
		if req.VersionID != "" && v.VersionID == req.VersionID {
			matched = v
			break
		}
		if req.VersionID == "" && hasStage(v.VersionStages, wantStage) {
			matched = v
			break
		}
	}
	if matched == nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "ResourceNotFoundException", "Secrets Manager can't find the specified secret value for staging label or version.")
		return
	}

	sec.LastAccessedDate = float64(time.Now().UTC().Unix())
	_ = t.rs.Put(ctx, kindSecret, sec.Name, sec)
	t.mu.Unlock()

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("Secrets Manager GetSecretValue %s", sec.Name), map[string]any{
		"action":      "secretsmanager:GetSecretValue",
		"secret_name": sec.Name,
		"secret_arn":  sec.ARN,
		"version_id":  matched.VersionID,
		"actor":       ident.Arn,
	})

	resp := map[string]any{
		"ARN":           sec.ARN,
		"Name":          sec.Name,
		"VersionId":     matched.VersionID,
		"VersionStages": matched.VersionStages,
		"CreatedDate":   matched.CreatedDate,
	}
	if matched.SecretString != "" {
		resp["SecretString"] = matched.SecretString
	}
	if matched.SecretBinary != "" {
		resp["SecretBinary"] = matched.SecretBinary
	}
	writeSecretsJSON(w, resp)
}

func (t *Twin) smCreateSecret(w http.ResponseWriter, ctx context.Context, ident authIdentity, body []byte) {
	var req struct {
		Name               string `json:"Name"`
		Description        string `json:"Description"`
		KmsKeyID           string `json:"KmsKeyId"`
		SecretString       string `json:"SecretString"`
		SecretBinary       string `json:"SecretBinary"`
		ClientRequestToken string `json:"ClientRequestToken"`
		Tags               []struct {
			Key   string `json:"Key"`
			Value string `json:"Value"`
		} `json:"Tags"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "malformed JSON request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidParameterException", "Name is required")
		return
	}

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}
	if existing, err := t.findSecretLocked(ctx, name); err == nil && existing.DeletedDate == 0 {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "ResourceExistsException", fmt.Sprintf("The operation failed because the secret %s already exists.", name))
		return
	}

	nowFloat := float64(time.Now().UTC().Unix())
	verID := firstNonEmpty(req.ClientRequestToken, store.NewUUIDv7())
	tags := make(map[string]string, len(req.Tags))
	for _, tg := range req.Tags {
		if tg.Key != "" {
			tags[tg.Key] = tg.Value
		}
	}
	sec := SecretRecord{
		ARN:             fmt.Sprintf("arn:aws:secretsmanager:%s:%s:secret:%s-%s", meta.Region, meta.AccountID, name, randomAlphaNum(6)),
		Name:            name,
		Description:     req.Description,
		KmsKeyID:        req.KmsKeyID,
		CreatedDate:     nowFloat,
		LastChangedDate: nowFloat,
		Tags:            tags,
		Versions: []SecretVersion{
			{
				VersionID:     verID,
				SecretString:  req.SecretString,
				SecretBinary:  req.SecretBinary,
				VersionStages: []string{"AWSCURRENT"},
				CreatedDate:   nowFloat,
			},
		},
	}
	err = t.rs.Put(ctx, kindSecret, sec.Name, sec)
	t.mu.Unlock()
	if err != nil {
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}

	t.emitTelemetry("audit", "info", "https", fmt.Sprintf("Secrets Manager CreateSecret %s", sec.Name), map[string]any{
		"action":      "secretsmanager:CreateSecret",
		"secret_name": sec.Name,
		"secret_arn":  sec.ARN,
		"version_id":  verID,
		"actor":       ident.Arn,
	})

	writeSecretsJSON(w, map[string]any{
		"ARN":       sec.ARN,
		"Name":      sec.Name,
		"VersionId": verID,
	})
}

func (t *Twin) smPutSecretValue(w http.ResponseWriter, ctx context.Context, ident authIdentity, body []byte) {
	var req struct {
		SecretID           string   `json:"SecretId"`
		SecretString       string   `json:"SecretString"`
		SecretBinary       string   `json:"SecretBinary"`
		ClientRequestToken string   `json:"ClientRequestToken"`
		VersionStages      []string `json:"VersionStages"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "malformed JSON request")
		return
	}
	if strings.TrimSpace(req.SecretID) == "" {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidParameterException", "SecretId is required")
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}
	sec, err := t.findSecretLocked(ctx, req.SecretID)
	if err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
		return
	}
	if sec.DeletedDate > 0 {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "You can't perform this operation on the secret because it was marked for deletion.")
		return
	}

	stages := req.VersionStages
	if len(stages) == 0 {
		stages = []string{"AWSCURRENT"}
	}
	verID := firstNonEmpty(req.ClientRequestToken, store.NewUUIDv7())
	nowFloat := float64(time.Now().UTC().Unix())

	if hasStage(stages, "AWSCURRENT") {
		demoteCurrentVersion(&sec)
	}
	sec.Versions = append(sec.Versions, SecretVersion{
		VersionID:     verID,
		SecretString:  req.SecretString,
		SecretBinary:  req.SecretBinary,
		VersionStages: stages,
		CreatedDate:   nowFloat,
	})
	sec.LastChangedDate = nowFloat

	err = t.rs.Put(ctx, kindSecret, sec.Name, sec)
	t.mu.Unlock()
	if err != nil {
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("Secrets Manager PutSecretValue %s", sec.Name), map[string]any{
		"action":      "secretsmanager:PutSecretValue",
		"secret_name": sec.Name,
		"secret_arn":  sec.ARN,
		"version_id":  verID,
		"actor":       ident.Arn,
	})

	writeSecretsJSON(w, map[string]any{
		"ARN":           sec.ARN,
		"Name":          sec.Name,
		"VersionId":     verID,
		"VersionStages": stages,
	})
}

func (t *Twin) smRotateSecret(w http.ResponseWriter, ctx context.Context, ident authIdentity, body []byte) {
	var req struct {
		SecretID           string `json:"SecretId"`
		ClientRequestToken string `json:"ClientRequestToken"`
		RotationLambdaARN  string `json:"RotationLambdaARN"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "malformed JSON request")
		return
	}
	if strings.TrimSpace(req.SecretID) == "" {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidParameterException", "SecretId is required")
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}
	sec, err := t.findSecretLocked(ctx, req.SecretID)
	if err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
		return
	}
	if sec.DeletedDate > 0 {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "You can't perform this operation on the secret because it was marked for deletion.")
		return
	}

	var curSecretStr string
	for _, v := range sec.Versions {
		if hasStage(v.VersionStages, "AWSCURRENT") {
			curSecretStr = v.SecretString
			break
		}
	}
	rotatedValue := rotateSecretPayload(curSecretStr)
	verID := firstNonEmpty(req.ClientRequestToken, store.NewUUIDv7())
	nowFloat := float64(time.Now().UTC().Unix())

	demoteCurrentVersion(&sec)
	sec.Versions = append(sec.Versions, SecretVersion{
		VersionID:     verID,
		SecretString:  rotatedValue,
		VersionStages: []string{"AWSCURRENT"},
		CreatedDate:   nowFloat,
	})
	sec.LastRotatedDate = nowFloat
	sec.LastChangedDate = nowFloat

	err = t.rs.Put(ctx, kindSecret, sec.Name, sec)
	t.mu.Unlock()
	if err != nil {
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}

	t.emitTelemetry("security", "info", "https", fmt.Sprintf("Secrets Manager RotateSecret %s", sec.Name), map[string]any{
		"action":      "secretsmanager:RotateSecret",
		"secret_name": sec.Name,
		"secret_arn":  sec.ARN,
		"version_id":  verID,
		"actor":       ident.Arn,
	})

	writeSecretsJSON(w, map[string]any{
		"ARN":       sec.ARN,
		"Name":      sec.Name,
		"VersionId": verID,
	})
}

func (t *Twin) smDeleteSecret(w http.ResponseWriter, ctx context.Context, ident authIdentity, body []byte) {
	var req struct {
		SecretID                   string `json:"SecretId"`
		ForceDeleteWithoutRecovery bool   `json:"ForceDeleteWithoutRecovery"`
		RecoveryWindowInDays       int    `json:"RecoveryWindowInDays"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidRequestException", "malformed JSON request")
		return
	}
	if strings.TrimSpace(req.SecretID) == "" {
		writeAWSJSONError(w, http.StatusBadRequest, "InvalidParameterException", "SecretId is required")
		return
	}

	t.mu.Lock()
	if _, err := t.ensureBootstrappedLocked(ctx); err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}
	sec, err := t.findSecretLocked(ctx, req.SecretID)
	if err != nil {
		t.mu.Unlock()
		writeAWSJSONError(w, http.StatusBadRequest, "ResourceNotFoundException", "Secrets Manager can't find the specified secret.")
		return
	}

	now := time.Now().UTC()
	var deletionDate float64
	if req.ForceDeleteWithoutRecovery {
		deletionDate = float64(now.Unix())
		_, err = t.rs.Delete(ctx, kindSecret, sec.Name)
	} else {
		days := req.RecoveryWindowInDays
		if days <= 0 {
			days = 30
		}
		deletionDate = float64(now.Add(time.Duration(days) * 24 * time.Hour).Unix())
		sec.DeletedDate = float64(now.Unix())
		sec.ScheduledDeletionDate = deletionDate
		err = t.rs.Put(ctx, kindSecret, sec.Name, sec)
	}
	t.mu.Unlock()
	if err != nil {
		writeAWSJSONError(w, http.StatusInternalServerError, "InternalServiceError", err.Error())
		return
	}

	t.emitTelemetry("security", "warn", "https", fmt.Sprintf("Secrets Manager DeleteSecret %s (force=%v)", sec.Name, req.ForceDeleteWithoutRecovery), map[string]any{
		"action":       "secretsmanager:DeleteSecret",
		"secret_name":  sec.Name,
		"secret_arn":   sec.ARN,
		"force_delete": req.ForceDeleteWithoutRecovery,
		"actor":        ident.Arn,
	})

	writeSecretsJSON(w, map[string]any{
		"ARN":          sec.ARN,
		"Name":         sec.Name,
		"DeletionDate": deletionDate,
	})
}

func hasStage(stages []string, target string) bool {
	for _, s := range stages {
		if s == target {
			return true
		}
	}
	return false
}

func demoteCurrentVersion(sec *SecretRecord) {
	for i := range sec.Versions {
		filtered := make([]string, 0, len(sec.Versions[i].VersionStages))
		wasCurrent := false
		for _, st := range sec.Versions[i].VersionStages {
			switch st {
			case "AWSCURRENT":
				wasCurrent = true
			case "AWSPREVIOUS":
				// Replace old AWSPREVIOUS with the newly demoted version.
			default:
				filtered = append(filtered, st)
			}
		}
		if wasCurrent {
			filtered = append(filtered, "AWSPREVIOUS")
		}
		sec.Versions[i].VersionStages = filtered
	}
}

func rotateSecretPayload(cur string) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(cur), &obj); err == nil && obj != nil {
		newPass := "rot_" + randomAlphaNum(24)
		if _, has := obj["password"]; has {
			obj["password"] = newPass
		} else if _, has := obj["secret"]; has {
			obj["secret"] = newPass
		} else if _, has := obj["api_key"]; has {
			obj["api_key"] = newPass
		} else {
			obj["rotated_value"] = newPass
		}
		if b, err := json.Marshal(obj); err == nil {
			return string(b)
		}
	}
	return "rot_" + randomAlphaNum(24)
}

// ---------- EC2 IMDSv1 / IMDSv2 Handler ----------

func (t *Twin) handleIMDS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	path := r.URL.Path

	// IMDSv2 token acquisition: PUT /latest/api/token
	if path == "/latest/api/token" {
		if r.Method != http.MethodPut {
			http.Error(w, "405 - Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		ttlStr := strings.TrimSpace(r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"))
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil || ttl < 1 || ttl > 21600 {
			http.Error(w, "400 - Bad Request: X-aws-ec2-metadata-token-ttl-seconds must be between 1 and 21600", http.StatusBadRequest)
			return
		}

		now := time.Now().UTC()
		tok := IMDSToken{
			Token:     "AQAEAA" + randomAlphaNum(40) + "==",
			TTL:       ttl,
			CreatedAt: now.Format(time.RFC3339),
			ExpiresAt: now.Add(time.Duration(ttl) * time.Second).Format(time.RFC3339),
		}

		t.mu.Lock()
		_, _ = t.ensureBootstrappedLocked(ctx)
		err = t.rs.Put(ctx, kindIMDSToken, tok.Token, tok)
		t.mu.Unlock()
		if err != nil {
			http.Error(w, "500 - Internal Server Error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-aws-ec2-metadata-token-ttl-seconds", strconv.Itoa(ttl))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(tok.Token))
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "405 - Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	t.mu.Lock()
	meta, err := t.ensureBootstrappedLocked(ctx)
	if err != nil {
		t.mu.Unlock()
		http.Error(w, "500 - Internal Server Error", http.StatusInternalServerError)
		return
	}
	var cfg IMDSConfig
	if err := t.rs.Get(ctx, kindIMDSConfig, "default", &cfg); err != nil {
		cfg = IMDSConfig{
			InstanceID:       DefaultInstanceID,
			LocalIPv4:        DefaultInstancePrivateIP,
			AMIID:            "ami-0simverse00000001",
			InstanceType:     "t3.medium",
			AvailabilityZone: DefaultAvailabilityZone,
			Region:           meta.Region,
			RoleName:         DefaultEC2RoleName,
			IMDSv1Enabled:    true,
		}
	}

	// Authenticate IMDSv2 token or fall back to IMDSv1 when enabled.
	imdsTok := strings.TrimSpace(r.Header.Get("X-aws-ec2-metadata-token"))
	imdsVersion := "v1"
	if imdsTok != "" {
		var storedTok IMDSToken
		if err := t.rs.Get(ctx, kindIMDSToken, imdsTok, &storedTok); err != nil {
			t.mu.Unlock()
			http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
			return
		}
		if exp, pErr := time.Parse(time.RFC3339, storedTok.ExpiresAt); pErr == nil && time.Now().UTC().After(exp) {
			t.mu.Unlock()
			http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
			return
		}
		imdsVersion = "v2"
	} else if !cfg.IMDSv1Enabled {
		t.mu.Unlock()
		http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
		return
	}

	switch path {
	case "/latest", "/latest/":
		t.mu.Unlock()
		writePlainText(w, "meta-data/\ndynamic/\n")
	case "/latest/meta-data", "/latest/meta-data/":
		t.mu.Unlock()
		writePlainText(w, "ami-id\nhostname\niam/\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nplacement/\n")
	case "/latest/meta-data/instance-id":
		t.mu.Unlock()
		writePlainText(w, cfg.InstanceID)
	case "/latest/meta-data/local-ipv4":
		t.mu.Unlock()
		writePlainText(w, cfg.LocalIPv4)
	case "/latest/meta-data/public-ipv4":
		t.mu.Unlock()
		if cfg.PublicIPv4 == "" {
			http.Error(w, "404 - Not Found", http.StatusNotFound)
			return
		}
		writePlainText(w, cfg.PublicIPv4)
	case "/latest/meta-data/ami-id":
		t.mu.Unlock()
		writePlainText(w, cfg.AMIID)
	case "/latest/meta-data/instance-type":
		t.mu.Unlock()
		writePlainText(w, cfg.InstanceType)
	case "/latest/meta-data/local-hostname", "/latest/meta-data/hostname":
		t.mu.Unlock()
		ipDash := strings.ReplaceAll(cfg.LocalIPv4, ".", "-")
		writePlainText(w, fmt.Sprintf("ip-%s.%s.compute.internal", ipDash, firstNonEmpty(cfg.Region, meta.Region)))
	case "/latest/meta-data/placement/availability-zone":
		t.mu.Unlock()
		writePlainText(w, cfg.AvailabilityZone)
	case "/latest/meta-data/placement/region":
		t.mu.Unlock()
		writePlainText(w, firstNonEmpty(cfg.Region, meta.Region))
	case "/latest/meta-data/iam", "/latest/meta-data/iam/":
		t.mu.Unlock()
		writePlainText(w, "security-credentials/\n")
	case "/latest/meta-data/iam/security-credentials", "/latest/meta-data/iam/security-credentials/":
		t.mu.Unlock()
		if cfg.RoleName == "" {
			http.Error(w, "404 - Not Found", http.StatusNotFound)
			return
		}
		writePlainText(w, cfg.RoleName)
	default:
		const rolePrefix = "/latest/meta-data/iam/security-credentials/"
		if strings.HasPrefix(path, rolePrefix) {
			wantRole := strings.TrimSuffix(strings.TrimPrefix(path, rolePrefix), "/")
			if cfg.RoleName == "" || wantRole != cfg.RoleName {
				t.mu.Unlock()
				http.Error(w, "404 - Not Found", http.StatusNotFound)
				return
			}
			var role IAMRole
			if err := t.rs.Get(ctx, kindIAMRole, cfg.RoleName, &role); errors.Is(err, store.ErrNotFound) {
				role = IAMRole{
					RoleName:   cfg.RoleName,
					RoleID:     newAWSID("AROA", 16),
					Arn:        fmt.Sprintf("arn:aws:iam::%s:role/%s", meta.AccountID, cfg.RoleName),
					Path:       "/",
					CreateDate: store.NowUTC(),
				}
				_ = t.rs.Put(ctx, kindIAMRole, role.RoleName, role)
			}
			sess, err := t.mintSTSSessionLocked(ctx, meta, role, cfg.InstanceID, 3600)
			t.mu.Unlock()
			if err != nil {
				http.Error(w, "500 - Internal Server Error", http.StatusInternalServerError)
				return
			}

			t.emitTelemetry("security", "info", "http", fmt.Sprintf("IMDS%s security credentials fetched for role %s", imdsVersion, role.RoleName), map[string]any{
				"action":        "imds:GetRoleCredentials",
				"imds_version":  imdsVersion,
				"instance_id":   cfg.InstanceID,
				"role_name":     role.RoleName,
				"access_key_id": sess.AccessKeyID,
			})

			saasutil.WriteJSON(w, http.StatusOK, map[string]any{
				"Code":            "Success",
				"LastUpdated":     sess.CreatedAt,
				"Type":            "AWS-HMAC",
				"AccessKeyId":     sess.AccessKeyID,
				"SecretAccessKey": sess.SecretAccessKey,
				"Token":           sess.SessionToken,
				"Expiration":      sess.Expiration,
			})
			return
		}
		t.mu.Unlock()
		http.Error(w, "404 - Not Found", http.StatusNotFound)
	}
}

func writePlainText(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}
