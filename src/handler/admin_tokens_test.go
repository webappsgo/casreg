package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAdminTokenAPIIsOwnerScopedAndRotationRevealsOnce(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-tokens-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	owner := model.ServerAdmin{Username: "owner", IsActive: true}
	other := model.ServerAdmin{Username: "other", IsActive: true}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	authToken := testutil.Credential(t, "adm_")
	ownerCredential := testutil.Credential(t, "adm_")
	otherCredential := testutil.Credential(t, "adm_")
	ownerToken := model.ServerAdminAPIToken{AdminID: owner.ID, Name: "automation", TokenHash: model.HashToken(ownerCredential), Prefix: ownerCredential[:8], Scopes: model.ScopeRead, IsActive: true}
	adminAuthToken := model.ServerAdminAPIToken{AdminID: owner.ID, Name: "login", TokenHash: model.HashToken(authToken), Prefix: authToken[:8], Scopes: model.ScopeGlobal, IsActive: true}
	otherToken := model.ServerAdminAPIToken{AdminID: other.ID, Name: "private", TokenHash: model.HashToken(otherCredential), Prefix: otherCredential[:8], Scopes: model.ScopeGlobal, IsActive: true}
	if err := db.Create(&ownerToken).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&otherToken).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&adminAuthToken).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	const apiPath = "/api/v1/server/administration/security/tokens"
	router.Get(apiPath, ListAdminTokens(db))
	router.Delete(apiPath+"/{id}", DeleteAdminToken(db))
	router.Post(apiPath+"/{id}/rotate", RotateAdminToken(db))
	request := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+authToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	listed := request(http.MethodGet, apiPath)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "automation") || strings.Contains(listed.Body.String(), "private") || strings.Contains(listed.Body.String(), ownerCredential) {
		t.Fatalf("owner token list status=%d body=%s", listed.Code, listed.Body.String())
	}

	missing := request(http.MethodDelete, apiPath+"/999999")
	otherOwner := request(http.MethodDelete, apiPath+"/"+adminTokenIDString(otherToken.ID))
	if missing.Code != http.StatusNotFound || otherOwner.Code != missing.Code || otherOwner.Body.String() != missing.Body.String() {
		t.Fatalf("missing/foreign IDs differ: missing=%d %s foreign=%d %s", missing.Code, missing.Body.String(), otherOwner.Code, otherOwner.Body.String())
	}

	rotated := request(http.MethodPost, apiPath+"/"+adminTokenIDString(ownerToken.ID)+"/rotate")
	if rotated.Code != http.StatusOK || strings.Contains(rotated.Body.String(), ownerCredential) {
		t.Fatalf("rotation status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	var response struct {
		Data rotatedAdminToken `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Token == "" || response.Data.Name != ownerToken.Name || response.Data.Scopes[0] != model.ScopeRead {
		t.Fatalf("rotation did not preserve token metadata: %+v", response.Data)
	}
	var stored model.ServerAdminAPIToken
	if err := db.First(&stored, ownerToken.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.TokenHash != model.HashToken(response.Data.Token) || stored.ExpiresAt != nil || stored.LastUsed != nil {
		t.Fatalf("rotated token was not stored safely: %+v", stored)
	}
	repeated := request(http.MethodGet, apiPath)
	if strings.Contains(repeated.Body.String(), response.Data.Token) {
		t.Fatal("list exposed the one-time token value")
	}

	if err := db.Model(&stored).Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	expired := request(http.MethodPost, apiPath+"/"+adminTokenIDString(ownerToken.ID)+"/rotate")
	if expired.Code != http.StatusNotFound {
		t.Fatalf("expired token rotation status=%d body=%s", expired.Code, expired.Body.String())
	}
}

func TestAdminProfileTokenReturnsAndRotatesAuthenticatedToken(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-profile-token-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "profile-owner", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	credential := testutil.Credential(t, "adm_")
	current := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: model.HashToken(credential), Prefix: credential[:8], Scopes: model.ScopeGlobal, IsActive: true}
	if err := db.Create(&current).Error; err != nil {
		t.Fatal(err)
	}
	otherCredential := testutil.Credential(t, "adm_")
	other := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "automation", TokenHash: model.HashToken(otherCredential), Prefix: otherCredential[:8], Scopes: model.ScopeRead, IsActive: true}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	const profileTokenPath = "/api/v1/server/administration/{username}/profile/token"
	router.Get(profileTokenPath, AdminProfileToken(db))
	router.Post(profileTokenPath, AdminProfileToken(db))
	request := func(method, username, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/server/administration/"+username+"/profile/token", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	got := request(http.MethodGet, admin.Username, credential)
	var listed struct {
		OK   bool `json:"ok"`
		Data struct {
			Prefix string `json:"prefix"`
			Token  string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if got.Code != http.StatusOK || !listed.OK || listed.Data.Prefix != credential[:8] || listed.Data.Token != "" {
		t.Fatalf("GET profile token status=%d body=%s", got.Code, got.Body.String())
	}

	rotated := request(http.MethodPost, admin.Username, credential)
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if rotated.Code != http.StatusOK || !result.OK || result.Data.Token == "" || result.Data.Token == credential {
		t.Fatalf("POST profile token status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	var stored model.ServerAdminAPIToken
	if err := db.First(&stored, current.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.TokenHash != model.HashToken(result.Data.Token) || stored.Name != current.Name || stored.Scopes != current.Scopes {
		t.Fatalf("rotated token metadata mismatch: %#v", stored)
	}
	var unchanged model.ServerAdminAPIToken
	if err := db.First(&unchanged, other.ID).Error; err != nil || unchanged.TokenHash != model.HashToken(otherCredential) || unchanged.Name != other.Name {
		t.Fatalf("non-profile token changed during profile rotation: %#v error=%v", unchanged, err)
	}

	wrongOwner := request(http.MethodGet, "different-admin", result.Data.Token)
	if wrongOwner.Code != http.StatusNotFound {
		t.Fatalf("foreign profile status=%d body=%s", wrongOwner.Code, wrongOwner.Body.String())
	}
}

func TestAdminProfileTokenWebActionCreatesRevealsOnceAndAdoptsExistingToken(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-profile-token-web-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.TOTPSecret{}, &model.TOTPRecoveryKey{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "TestOnly9!")
	admin := model.ServerAdmin{Username: "profile-web-owner", IsActive: true}
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	sessionValue := testutil.Credential(t, "")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(sessionValue), ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, "")}, Server: config.ServerConfig{AdminPath: "administration"}}
	webToken := testutil.Credential(t, "adm_")
	webTokenRow := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "automation", TokenHash: model.HashToken(webToken), Prefix: webToken[:8], Scopes: model.ScopeRead, IsActive: true}
	if err := db.Create(&webTokenRow).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Post("/{username}/profile/token", AdminProfileTokenWebAction(cfg, db, false))
	router.Post("/{username}/profile/token/existing", AdminProfileTokenWebAction(cfg, db, true))
	request := func(path string, values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	created := request("/profile-web-owner/profile/token", url.Values{"current_password": {password}})
	if created.Code != http.StatusSeeOther || !strings.Contains(created.Header().Get("Location"), "notice=token-created") {
		t.Fatalf("profile token create status=%d location=%q body=%s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	var profile model.ServerAdminAPIToken
	if err := db.Where("admin_id = ? AND name = ?", admin.ID, "profile").First(&profile).Error; err != nil {
		t.Fatalf("profile token was not created: %v", err)
	}
	revealed := consumeAdminTokenReveal(db, admin.ID, sessionValue, cfg)
	if revealed == "" || model.HashToken(revealed) != profile.TokenHash || consumeAdminTokenReveal(db, admin.ID, sessionValue, cfg) != "" {
		t.Fatal("new profile token was not disclosed exactly once")
	}
	candidate, err := model.GenerateTokenForRole(model.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	other := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "cli", TokenHash: model.HashToken(candidate), Prefix: candidate[:8], Scopes: model.ScopeReadWrite, IsActive: true}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	adopted := request("/profile-web-owner/profile/token/existing", url.Values{"current_password": {password}, "existing_token": {candidate}})
	if adopted.Code != http.StatusSeeOther || !strings.Contains(adopted.Header().Get("Location"), "notice=token-adopted") {
		t.Fatalf("profile token adopt status=%d location=%q body=%s", adopted.Code, adopted.Header().Get("Location"), adopted.Body.String())
	}
	if err := db.First(&other, other.ID).Error; err != nil || other.Name != "profile" || other.TokenHash != model.HashToken(candidate) || other.Scopes != model.ScopeReadWrite {
		t.Fatalf("existing token was not adopted unchanged: %+v error=%v", other, err)
	}
	if err := db.First(&profile, profile.ID).Error; err != nil || profile.IsActive || profile.RevokedAt == nil {
		t.Fatalf("previous profile token was not revoked: %+v error=%v", profile, err)
	}
	if consumeAdminTokenReveal(db, admin.ID, sessionValue, cfg) != "" {
		t.Fatal("adopting a token disclosed a secret")
	}
}

func TestAdminTokensPageRendersOnlyOwnerSafeMetadata(t *testing.T) {
	page, err := parseAdminShellPage(server.Assets, "server/template/page/admin_tokens.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var rendered strings.Builder
	if err := executePageTemplate(&rendered, page, adminPageView{ApplicationName: "casreg", AdminPath: "administration", Admin: "owner", CSRF: "csrf", Theme: "dark", Preferences: adminPreference{FontSize: "medium"}, Tokens: []adminTokenPageRow{{Name: "automation", Prefix: "adm_1234…", Scopes: []string{model.ScopeRead}, CreatedAt: time.Now().UTC().Format(time.RFC3339), Status: "Active"}}}); err != nil {
		t.Fatalf("render admin token template: %v", err)
	}
	db, err := gorm.Open(sqlite.Open("file:admin-tokens-page-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "owner", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	secret := testutil.Credential(t, "adm_")
	sessionValue := testutil.Credential(t, "session-")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(sessionValue), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "automation", TokenHash: model.HashToken(secret), Prefix: secret[:8], Scopes: model.ScopeRead, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.Security(cfg))
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Get("/server/administration/security/tokens", AdminTokensPage(db, server.Assets, "casreg", "Registry"))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/security/tokens", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "automation") || !strings.Contains(response.Body.String(), secret[:8]) || strings.Contains(response.Body.String(), secret) || strings.Contains(response.Body.String(), model.HashToken(secret)) {
		t.Fatalf("admin token page status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `data-font-size="medium"`) || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("admin token page shell/cache policy missing: headers=%v", response.Header())
	}
}

func TestAdminTokenWebActionsUseCSRFAndRevealRotationOnce(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-token-web-actions?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateAdminPreferences(db); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "owner", IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	sessionValue := testutil.Credential(t, "session-")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(sessionValue), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	secret := testutil.Credential(t, "adm_")
	token := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "automation", TokenHash: model.HashToken(secret), Prefix: secret[:8], Scopes: model.ScopeRead, IsActive: true}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, "key-"), CSRFSecret: testutil.Credential(t, "csrf-")}}
	router := chi.NewRouter()
	router.Use(middleware.Security(cfg))
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	path := "/server/administration/security/tokens"
	router.Get(path, AdminTokensPageWithConfig(cfg, db, server.Assets))
	router.Post(path+"/{id}/rotate", AdminTokenWebAction(cfg, db, "rotate"))
	router.Post(path+"/{id}/revoke", AdminTokenWebAction(cfg, db, "revoke"))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, path+"/"+adminTokenIDString(token.ID)+"/rotate", strings.NewReader("csrf_token="+url.QueryEscape(csrf)))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "status=rotated") {
		t.Fatalf("rotate response status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var savedSession model.AdminSession
	if err := db.Where("token_hash = ?", model.HashSessionToken(sessionValue)).First(&savedSession).Error; err != nil {
		t.Fatal(err)
	}
	if savedSession.TokenRevealCiphertext == "" || strings.Contains(savedSession.TokenRevealCiphertext, secret) {
		t.Fatal("replacement token was not encrypted in the admin session")
	}
	get := httptest.NewRequest(http.MethodGet, path+"?status=rotated", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	page := httptest.NewRecorder()
	router.ServeHTTP(page, get)
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), secret) {
		t.Fatalf("rotation reveal page status=%d", page.Code)
	}
	var stored model.ServerAdminAPIToken
	if err := db.First(&stored, token.ID).Error; err != nil {
		t.Fatal(err)
	}
	var plaintext string
	for _, line := range strings.Split(page.Body.String(), "\n") {
		if strings.Contains(line, `id="revealed-token"`) {
			plaintext = strings.TrimSpace(strings.Split(strings.Split(line, `value="`)[1], `"`)[0])
		}
	}
	if plaintext == "" || stored.TokenHash != model.HashToken(plaintext) || !strings.Contains(page.Body.String(), "Copy your API token") {
		t.Fatal("rotated token was not shown once after the redirect")
	}
	if err := db.Where("token_hash = ?", model.HashSessionToken(sessionValue)).First(&savedSession).Error; err != nil || savedSession.TokenRevealCiphertext != "" {
		t.Fatalf("one-time token reveal was not consumed: session=%+v err=%v", savedSession, err)
	}
	second := httptest.NewRequest(http.MethodGet, path, nil)
	second.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	secondPage := httptest.NewRecorder()
	router.ServeHTTP(secondPage, second)
	if strings.Contains(secondPage.Body.String(), plaintext) {
		t.Fatal("rotated token remained visible after its first page load")
	}
	noCSRF := httptest.NewRequest(http.MethodPost, path+"/"+adminTokenIDString(token.ID)+"/revoke", nil)
	noCSRF.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionValue})
	blocked := httptest.NewRecorder()
	router.ServeHTTP(blocked, noCSRF)
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("mutation without CSRF token status=%d body=%s", blocked.Code, blocked.Body.String())
	}
}

func adminTokenIDString(value uint) string {
	return strconv.FormatUint(uint64(value), 10)
}
