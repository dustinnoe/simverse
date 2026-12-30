package saasutil_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func TestAuthStoreDefaultsSeedRevokeAndOAuth2(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auth := saasutil.NewAuthStore(st.NewRepository("testsaas"), []saasutil.Credential{
		{ID: "def-tok", Kind: saasutil.AuthKindBearer, Token: "tok_default", Owner: "alice"},
		{ID: "def-client", Kind: saasutil.AuthKindOAuthClient, ClientID: "cid", ClientSecret: "csec", Owner: "app"},
	})

	if _, ok := auth.ValidateToken(ctx, "tok_default", saasutil.AuthKindBearer); !ok {
		t.Fatalf("expected default token to validate")
	}
	if _, ok := auth.ValidateToken(ctx, "tok_wrong", saasutil.AuthKindBearer); ok {
		t.Fatalf("expected unknown token to fail")
	}

	// Revoke default token
	revoked, err := auth.RevokeByToken(ctx, "tok_default")
	if err != nil || !revoked {
		t.Fatalf("revoke failed: %v %v", revoked, err)
	}
	if _, ok := auth.ValidateToken(ctx, "tok_default", saasutil.AuthKindBearer); ok {
		t.Fatalf("expected revoked token to fail")
	}

	// OAuth2 client_credentials flow
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", "cid")
	form.Set("client_secret", "csec")
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	auth.HandleOAuth2Token(rec, req, saasutil.OAuthTokenOptions{TokenPrefix: "at_"})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var tokResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	at, _ := tokResp["access_token"].(string)
	if !strings.HasPrefix(at, "at_") {
		t.Fatalf("unexpected access_token: %q", at)
	}
	if _, ok := auth.ValidateToken(ctx, at, saasutil.AuthKindOAuthAccess); !ok {
		t.Fatalf("expected minted oauth access token to validate")
	}
}
