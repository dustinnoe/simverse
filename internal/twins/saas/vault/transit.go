package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) handleTransit(w http.ResponseWriter, r *http.Request, subPath string) {
	subPath = strings.TrimPrefix(subPath, "/")

	switch {
	case subPath == "keys" || subPath == "keys/":
		if r.Method == "LIST" || (r.Method == http.MethodGet && strings.EqualFold(r.URL.Query().Get("list"), "true")) {
			t.handleTransitListKeys(w, r)
			return
		}
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")

	case strings.HasPrefix(subPath, "keys/"):
		rest := strings.Trim(strings.TrimPrefix(subPath, "keys/"), "/")
		if strings.HasSuffix(rest, "/rotate") {
			name := strings.TrimSuffix(rest, "/rotate")
			if name == "" || strings.Contains(name, "/") {
				writeVaultError(w, http.StatusBadRequest, "invalid transit key name")
				return
			}
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
				return
			}
			t.handleTransitRotateKey(w, r, name)
			return
		}
		if rest == "" || strings.Contains(rest, "/") {
			writeVaultError(w, http.StatusBadRequest, "invalid transit key name")
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut:
			t.handleTransitCreateKey(w, r, rest)
		case http.MethodGet:
			t.handleTransitReadKey(w, r, rest)
		default:
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		}

	case strings.HasPrefix(subPath, "encrypt/"):
		name := strings.Trim(strings.TrimPrefix(subPath, "encrypt/"), "/")
		if name == "" {
			writeVaultError(w, http.StatusBadRequest, "transit key name is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTransitEncrypt(w, r, name)

	case strings.HasPrefix(subPath, "decrypt/"):
		name := strings.Trim(strings.TrimPrefix(subPath, "decrypt/"), "/")
		if name == "" {
			writeVaultError(w, http.StatusBadRequest, "transit key name is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTransitDecrypt(w, r, name)

	case strings.HasPrefix(subPath, "rewrap/"):
		name := strings.Trim(strings.TrimPrefix(subPath, "rewrap/"), "/")
		if name == "" {
			writeVaultError(w, http.StatusBadRequest, "transit key name is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handleTransitRewrap(w, r, name)

	default:
		writeVaultError(w, http.StatusNotFound, "unsupported transit path")
	}
}

func generateAES256KeyBase64() (string, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

func (t *Twin) createTransitKeyLocked(ctx context.Context, name, keyType string, exportable bool) (TransitKeyRecord, error) {
	var existing TransitKeyRecord
	err := t.db.Get(ctx, kindTransitKey, name, &existing)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return TransitKeyRecord{}, err
	}

	if strings.TrimSpace(keyType) == "" {
		keyType = "aes256-gcm96"
	}
	keyMat, err := generateAES256KeyBase64()
	if err != nil {
		return TransitKeyRecord{}, err
	}
	now := time.Now().UTC()
	rec := TransitKeyRecord{
		Name:                 name,
		Type:                 keyType,
		LatestVersion:        1,
		MinDecryptionVersion: 1,
		MinEncryptionVersion: 0,
		DeletionAllowed:      false,
		Exportable:           exportable,
		Keys:                 map[int]string{1: keyMat},
		KeyCreated:           map[int]int64{1: now.Unix()},
		CreatedAt:            now.Format(time.RFC3339),
		UpdatedAt:            now.Format(time.RFC3339),
	}
	if err := t.db.Put(ctx, kindTransitKey, name, rec); err != nil {
		return TransitKeyRecord{}, err
	}
	return rec, nil
}

func transitKeyMetadata(rec TransitKeyRecord) map[string]any {
	keysMeta := make(map[string]int64, len(rec.KeyCreated))
	for v, ts := range rec.KeyCreated {
		keysMeta[strconv.Itoa(v)] = ts
	}
	return map[string]any{
		"name":                   rec.Name,
		"type":                   rec.Type,
		"latest_version":         rec.LatestVersion,
		"min_decryption_version": rec.MinDecryptionVersion,
		"min_encryption_version": rec.MinEncryptionVersion,
		"deletion_allowed":       rec.DeletionAllowed,
		"exportable":             rec.Exportable,
		"supports_encryption":    true,
		"supports_decryption":    true,
		"supports_signing":       false,
		"keys":                   keysMeta,
	}
}

func (t *Twin) handleTransitCreateKey(w http.ResponseWriter, r *http.Request, name string) {
	var body struct {
		Type       string `json:"type"`
		Exportable bool   `json:"exportable"`
	}
	_ = saasutil.DecodeJSON(r, &body)

	t.mu.Lock()
	rec, err := t.createTransitKeyLocked(r.Context(), name, body.Type, body.Exportable)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeVaultData(w, http.StatusOK, transitKeyMetadata(rec))
}

func (t *Twin) handleTransitReadKey(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	var rec TransitKeyRecord
	err := t.db.Get(r.Context(), kindTransitKey, name, &rec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound, "encryption key not found")
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeVaultData(w, http.StatusOK, transitKeyMetadata(rec))
}

func (t *Twin) handleTransitListKeys(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	recs, err := t.db.List(r.Context(), kindTransitKey)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	keys := make([]string, 0, len(recs))
	for _, rec := range recs {
		var k TransitKeyRecord
		if err := json.Unmarshal(rec.Payload, &k); err == nil && k.Name != "" {
			keys = append(keys, k.Name)
		}
	}
	sort.Strings(keys)
	writeVaultData(w, http.StatusOK, map[string]any{"keys": keys})
}

func (t *Twin) handleTransitRotateKey(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	var rec TransitKeyRecord
	err := t.db.Get(r.Context(), kindTransitKey, name, &rec)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeVaultError(w, http.StatusNotFound, "encryption key not found")
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	keyMat, err := generateAES256KeyBase64()
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	nextVer := rec.LatestVersion + 1
	if rec.Keys == nil {
		rec.Keys = make(map[int]string)
	}
	if rec.KeyCreated == nil {
		rec.KeyCreated = make(map[int]int64)
	}
	rec.LatestVersion = nextVer
	rec.Keys[nextVer] = keyMat
	rec.KeyCreated[nextVer] = now.Unix()
	rec.UpdatedAt = now.Format(time.RFC3339)

	err = t.db.Put(r.Context(), kindTransitKey, name, rec)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeVaultData(w, http.StatusOK, transitKeyMetadata(rec))
}

func encryptAESGCM(keyB64 string, version int, plaintext []byte, aad []byte) (string, error) {
	keyBytes, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return "", fmt.Errorf("decode transit key: %w", err)
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return fmt.Sprintf("vault:v%d:%s", version, base64.StdEncoding.EncodeToString(sealed)), nil
}

func decryptAESGCM(rec TransitKeyRecord, ciphertext string, aad []byte) ([]byte, error) {
	parts := strings.SplitN(strings.TrimSpace(ciphertext), ":", 3)
	if len(parts) != 3 || parts[0] != "vault" || !strings.HasPrefix(parts[1], "v") {
		return nil, fmt.Errorf("invalid ciphertext format")
	}
	ver, err := strconv.Atoi(strings.TrimPrefix(parts[1], "v"))
	if err != nil || ver <= 0 {
		return nil, fmt.Errorf("invalid ciphertext key version")
	}
	if ver < rec.MinDecryptionVersion {
		return nil, fmt.Errorf("ciphertext version %d is below min_decryption_version %d", ver, rec.MinDecryptionVersion)
	}
	keyB64, ok := rec.Keys[ver]
	if !ok {
		return nil, fmt.Errorf("key version %d not found", ver)
	}
	keyBytes, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, fmt.Errorf("decode transit key: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid ciphertext base64")
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce := raw[:gcm.NonceSize()]
	ct := raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("ciphertext verification failed")
	}
	return plain, nil
}

func (t *Twin) handleTransitEncrypt(w http.ResponseWriter, r *http.Request, name string) {
	var body struct {
		Plaintext string `json:"plaintext"`
		Context   string `json:"context"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	if body.Plaintext == "" {
		writeVaultError(w, http.StatusBadRequest, "missing plaintext to encrypt")
		return
	}
	plainBytes, err := base64.StdEncoding.DecodeString(body.Plaintext)
	if err != nil {
		writeVaultError(w, http.StatusBadRequest, "plaintext must be valid base64")
		return
	}
	var aad []byte
	if body.Context != "" {
		aad, err = base64.StdEncoding.DecodeString(body.Context)
		if err != nil {
			writeVaultError(w, http.StatusBadRequest, "context must be valid base64")
			return
		}
	}

	t.mu.Lock()
	var rec TransitKeyRecord
	err = t.db.Get(r.Context(), kindTransitKey, name, &rec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound, "encryption key not found")
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	keyB64, ok := rec.Keys[rec.LatestVersion]
	if !ok {
		writeVaultError(w, http.StatusInternalServerError, "latest key version missing")
		return
	}
	ct, err := encryptAESGCM(keyB64, rec.LatestVersion, plainBytes, aad)
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"ciphertext":  ct,
		"key_version": rec.LatestVersion,
	})
}

func (t *Twin) handleTransitDecrypt(w http.ResponseWriter, r *http.Request, name string) {
	var body struct {
		Ciphertext string `json:"ciphertext"`
		Context    string `json:"context"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	if body.Ciphertext == "" {
		writeVaultError(w, http.StatusBadRequest, "missing ciphertext to decrypt")
		return
	}
	var aad []byte
	if body.Context != "" {
		var err error
		aad, err = base64.StdEncoding.DecodeString(body.Context)
		if err != nil {
			writeVaultError(w, http.StatusBadRequest, "context must be valid base64")
			return
		}
	}

	t.mu.Lock()
	var rec TransitKeyRecord
	err := t.db.Get(r.Context(), kindTransitKey, name, &rec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound, "encryption key not found")
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	plain, err := decryptAESGCM(rec, body.Ciphertext, aad)
	if err != nil {
		writeVaultError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"plaintext": base64.StdEncoding.EncodeToString(plain),
	})
}

func (t *Twin) handleTransitRewrap(w http.ResponseWriter, r *http.Request, name string) {
	var body struct {
		Ciphertext string `json:"ciphertext"`
		Context    string `json:"context"`
	}
	if err := saasutil.DecodeJSON(r, &body); err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	if body.Ciphertext == "" {
		writeVaultError(w, http.StatusBadRequest, "missing ciphertext to rewrap")
		return
	}
	var aad []byte
	if body.Context != "" {
		var err error
		aad, err = base64.StdEncoding.DecodeString(body.Context)
		if err != nil {
			writeVaultError(w, http.StatusBadRequest, "context must be valid base64")
			return
		}
	}

	t.mu.Lock()
	var rec TransitKeyRecord
	err := t.db.Get(r.Context(), kindTransitKey, name, &rec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound, "encryption key not found")
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	plain, err := decryptAESGCM(rec, body.Ciphertext, aad)
	if err != nil {
		writeVaultError(w, http.StatusBadRequest, err.Error())
		return
	}
	ct, err := encryptAESGCM(rec.Keys[rec.LatestVersion], rec.LatestVersion, plain, aad)
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"ciphertext":  ct,
		"key_version": rec.LatestVersion,
	})
}
