package handler

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestSAMLAPILogoutRevokesOnlyFederatedCredentials(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.SAML.Enabled = true
	cfg.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "work", Enabled: true}}
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "saml-user", Email: "saml-user@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, EmailVerified: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sessions := []model.UserSession{
		{UserID: user.ID, Source: "saml:work", SAMLNameID: "subject", SAMLSessionIndex: "index-1", TokenHash: "saml-session-hash", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
		{UserID: user.ID, Source: "password", TokenHash: "password-session-hash", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	for i := range sessions {
		if err := db.Create(&sessions[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	tokens := []model.Token{
		{UserID: user.ID, Name: "saml token", Source: "saml:work", TokenHash: "saml-token-hash", IsActive: true},
		{UserID: user.ID, Name: "local token", Source: "local", TokenHash: "local-token-hash", IsActive: true},
	}
	for i := range tokens {
		if err := db.Create(&tokens[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	router := chi.NewRouter()
	router.Post("/logout/{provider}", SAMLAPILogout(cfg, db))
	call := func(method string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "/logout/work", nil)
		if authenticated {
			request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if got := call(http.MethodGet, true); got.Code != http.StatusMethodNotAllowed || got.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("wrong method status=%d Allow=%q", got.Code, got.Header().Get("Allow"))
	}
	if got := call(http.MethodPost, false); got.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous status=%d", got.Code)
	}
	response := call(http.MethodPost, true)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"logged_out": true`) {
		t.Fatalf("logout status=%d body=%s", response.Code, response.Body.String())
	}
	var savedSessions []model.UserSession
	if err := db.Where("user_id = ?", user.ID).Order("id").Find(&savedSessions).Error; err != nil {
		t.Fatal(err)
	}
	if len(savedSessions) != 2 || savedSessions[0].RevokedAt == nil || savedSessions[1].RevokedAt != nil {
		t.Fatalf("logout session revocation = %+v", savedSessions)
	}
	var savedTokens []model.Token
	if err := db.Where("user_id = ?", user.ID).Order("id").Find(&savedTokens).Error; err != nil {
		t.Fatal(err)
	}
	if len(savedTokens) != 2 || savedTokens[0].RevokedAt == nil || savedTokens[1].RevokedAt != nil {
		t.Fatalf("logout token revocation = %+v", savedTokens)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 2 || cookies[0].MaxAge != -1 || cookies[1].MaxAge != -1 {
		t.Fatalf("logout cookies = %+v", cookies)
	}
}

func TestSAMLLogoutTerminatesMatchingProviderNameIDAndSessionIndex(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ExternalIdentity{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "slo-user", Email: "slo-user@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, EmailVerified: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, session := range []model.UserSession{
		{UserID: user.ID, Source: "saml:work", SAMLNameID: "subject", SAMLSessionIndex: "index-1", TokenHash: "session-one", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
		{UserID: user.ID, Source: "saml:work", SAMLNameID: "subject", SAMLSessionIndex: "index-2", TokenHash: "session-two", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
		{UserID: user.ID, Source: "saml:other", SAMLNameID: "subject", SAMLSessionIndex: "index-1", TokenHash: "other-provider-session", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := db.Create(&session).Error; err != nil {
			t.Fatal(err)
		}
	}
	identity := model.ExternalIdentity{ProviderType: "saml", ProviderName: "work", ExternalID: "external-subject", AccountType: "user", AccountID: user.ID, SAMLNameID: "subject", SAMLSessionIndex: "index-1"}
	if err := db.Create(&identity).Error; err != nil {
		t.Fatal(err)
	}
	requestXML := []byte(`<LogoutRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol"><NameID>subject</NameID><SessionIndex>index-1</SessionIndex></LogoutRequest>`)
	indexes := samlLogoutSessionIndexes(requestXML)
	if len(indexes) != 1 || indexes[0] != "index-1" {
		t.Fatalf("parsed session indexes = %v", indexes)
	}
	if err := terminateSAMLIdentities(db, "work", "subject", indexes...); err != nil {
		t.Fatal(err)
	}
	var sessions []model.UserSession
	if err := db.Order("id").Find(&sessions).Error; err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 3 || sessions[0].RevokedAt == nil || sessions[1].RevokedAt != nil || sessions[2].RevokedAt != nil {
		t.Fatalf("logout did not target only the matching provider session: %+v", sessions)
	}
}

func TestSAMLLogoutRoutesFailClosedAndRedirectMessageDecoding(t *testing.T) {
	cfg := &config.Config{}
	db := identityTestDB(t)
	router := chi.NewRouter()
	router.Get("/logout/{provider}", SAMLSPInitiatedLogout(cfg, db))
	router.Handle("/callback/{provider}", SAMLLogoutCallback(cfg, db))

	for _, test := range []struct {
		name, method, path string
		want               int
	}{
		{"disabled SP logout", http.MethodGet, "/logout/work", http.StatusNotFound},
		{"disabled callback", http.MethodPost, "/callback/work", http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(test.method, test.path, nil))
			if response.Code != test.want {
				t.Fatalf("status=%d, want %d; body=%s", response.Code, test.want, response.Body.String())
			}
		})
	}

	cfg.Auth.SAML.Enabled = true
	cfg.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "work", Enabled: true, SLOEnabled: true}}
	method := httptest.NewRecorder()
	router.ServeHTTP(method, httptest.NewRequest(http.MethodPut, "/callback/work", nil))
	if method.Code != http.StatusMethodNotAllowed {
		t.Fatalf("callback wrong-method status=%d", method.Code)
	}
	callback := httptest.NewRecorder()
	router.ServeHTTP(callback, httptest.NewRequest(http.MethodPost, "/callback/work", strings.NewReader("SAMLRequest=%25")))
	if callback.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured callback status=%d body=%s", callback.Code, callback.Body.String())
	}

	for _, encoded := range []string{"not-base64", base64.StdEncoding.EncodeToString([]byte("not-deflate"))} {
		if _, err := decodeSAMLRedirectMessage(encoded); err == nil {
			t.Errorf("invalid redirect message %q decoded successfully", encoded)
		}
	}
	var invalidResponse *types.LogoutResponse
	if err := decodeSAMLRedirectResponse("not-base64", &invalidResponse); err == nil {
		t.Fatal("invalid redirect response was accepted")
	}

	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	responseXML := []byte(`<LogoutResponse xmlns="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_request" Destination="https://sp.example.com/logout"/>`)
	if _, err := writer.Write(responseXML); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(compressed.Bytes())
	var logoutResponse *types.LogoutResponse
	if err := decodeSAMLRedirectResponse(encoded, &logoutResponse); err != nil {
		t.Fatalf("valid redirect response decode failed: %v", err)
	}
	if logoutResponse == nil || logoutResponse.InResponseTo != "_request" {
		t.Fatalf("decoded logout response = %+v", logoutResponse)
	}
	if verifySAMLRedirectSignature(httptest.NewRequest(http.MethodGet, "/?SAMLRequest=x", nil), &saml2.SAMLServiceProvider{}, map[string][]string{"SAMLRequest": {"x"}}) {
		t.Fatal("redirect request without a signature was accepted")
	}
}
