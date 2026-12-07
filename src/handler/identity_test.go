package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func identityTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db = db.Set("casreg:encryption_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.UserPreference{}, &model.UserSession{}, &model.UserActivity{}, &model.EmailVerification{}, &model.PasswordReset{}, &model.PasswordHistory{}, &model.Token{}, &model.TOTPSecret{}, &model.TOTPRecoveryKey{}, &model.RecoveryKey{}, &model.RecoveryAcknowledgement{}, &model.AppSecret{}, &model.TOTPEnrollment{}, &model.PartialSession{}, &model.Passkey{}, &model.WebAuthnChallenge{}, &model.ReauthProof{}, &model.PasskeyChallenge{}, &model.PasskeyAssertionChallenge{}, &model.PasskeyReauthProof{}, &model.PendingPasskey{}, &model.AdminNotification{}); err != nil {
		t.Fatal(err)
	}
	db = db.Session(&gorm.Session{NewDB: true})
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func TestEmailVerificationConsumesSingleUseTokenAndActivatesUser(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "verify-user", Email: "verify@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: false, EmailVerified: false, Status: "pending_verification"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "")
	digest := sha256.Sum256([]byte(token))
	verification := model.EmailVerification{TokenHash: hex.EncodeToString(digest[:]), UserType: "user", UserID: user.ID, Email: user.Email, ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := db.Create(&verification).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{"token":"`+token+`"}`))
	response := httptest.NewRecorder()
	VerifyEmailAPI(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"verified": true`) {
		t.Fatalf("verification status=%d body=%s", response.Code, response.Body.String())
	}
	if err := db.First(&user, user.ID).Error; err != nil || !user.IsActive || !user.EmailVerified || user.Status != "active" {
		t.Fatalf("verification did not activate user: user=%+v err=%v", user, err)
	}
	replay := httptest.NewRecorder()
	VerifyEmailAPI(db).ServeHTTP(replay, httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{"token":"`+token+`"}`)))
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "INVALID_VERIFICATION_TOKEN") {
		t.Fatalf("replayed verification status=%d body=%s", replay.Code, replay.Body.String())
	}
	if verification.TokenHash == token {
		t.Fatal("verification token was stored without hashing")
	}
}

func TestEmailVerificationPageUsesServerTemplate(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "verify-page", Email: "verify-page@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: false, Status: "pending_verification"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "")
	digest := sha256.Sum256([]byte(token))
	if err := db.Create(&model.EmailVerification{TokenHash: hex.EncodeToString(digest[:]), UserType: "user", UserID: user.ID, Email: user.Email, ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	assets := server.Assets
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "/prefix"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	page := VerifyEmailPage(cfg, db, assets)
	router := chi.NewRouter()
	router.Use(middleware.Security(cfg))
	router.Get("/server/auth/verify/{token}", page)
	router.Head("/server/auth/verify/{token}", HeadOnly(page))
	head := httptest.NewRecorder()
	router.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/server/auth/verify/"+token, nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || !emailVerificationAvailable(db, token) {
		t.Fatalf("verification HEAD status=%d body=%q consumed token", head.Code, head.Body.String())
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `action="/prefix/server/auth/verify/`+token+`"`) || !strings.Contains(response.Body.String(), `<html lang="en" dir="ltr"`) || !strings.Contains(response.Body.String(), `id="main-content"`) || !strings.Contains(response.Body.String(), `name="csrf_token" value="`) || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" || !emailVerificationAvailable(db, token) {
		t.Fatalf("verification page status=%d body=%s", response.Code, response.Body.String())
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	postRouter := chi.NewRouter()
	postRouter.Use(middleware.Security(cfg))
	postRouter.Post("/server/auth/verify/{token}", page)
	post := httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader("csrf_token="+url.QueryEscape(csrf)))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	postResponse := httptest.NewRecorder()
	postRouter.ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || emailVerificationAvailable(db, token) {
		t.Fatalf("verification confirmation status=%d body=%s token_available=%t", postResponse.Code, postResponse.Body.String(), emailVerificationAvailable(db, token))
	}
}

func TestPublicRegistrationEnforcesEmailDomainRestrictions(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	cfg := &config.Config{Users: config.UsersConfig{Enabled: true, RegistrationMode: "open", AllowedEmailDomains: []string{"example.test"}, BlockedEmailDomains: []string{"blocked.example.com"}}}
	for _, test := range []struct {
		name  string
		email string
	}{
		{name: "domain outside allowlist", email: "first@outside.test"},
		{name: "blocked domain overrides allowlist", email: "second@blocked.example.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := `{"username":"` + strings.ReplaceAll(test.name, " ", "-") + `","email":"` + test.email + `","password":"` + password + `"}`
			response := httptest.NewRecorder()
			Register(cfg, db).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body)))
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"error": "INVALID_REQUEST"`) || !strings.Contains(response.Body.String(), "The request is invalid.") {
				t.Fatalf("registration status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	response := httptest.NewRecorder()
	body := `{"username":"allowed-user","email":"person@EXAMPLE.TEST","password":"` + password + `"}`
	Register(cfg, db).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body)))
	if response.Code != http.StatusCreated {
		t.Fatalf("case-insensitive allowed domain status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.User{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("rejected registrations created accounts: count=%d err=%v", count, err)
	}
}

func TestRegistrationEnforcesConfiguredPasswordPolicy(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Users: config.UsersConfig{Enabled: true, RegistrationMode: "open"}, Security: config.SecurityConfig{Password: config.PasswordPolicyConfig{MinLength: 16, RequireNumber: true}}}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"username":"policy-user","email":"policy@example.test","password":"short-password"}`))
	Register(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"error": "INVALID_PASSWORD"`) {
		t.Fatalf("registration policy status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.User{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("policy-rejected account was created: count=%d err=%v", count, err)
	}
}

func TestRegistrationEnforcesSharedReservedUsernameNamespace(t *testing.T) {
	db := identityTestDB(t)
	if err := db.Create(&model.Organization{Name: "existing-team", Visibility: model.VisibilityPublic, IsPublic: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Users: config.UsersConfig{Enabled: true, RegistrationMode: "open"}}
	password := testutil.Credential(t, "")
	for _, username := range []string{"admin", "root2", "existing-team", "ＡＤＭＩＮ"} {
		body := `{"username":"` + username + `","email":"` + strings.ReplaceAll(username, " ", "") + `@example.test","password":"` + password + `"}`
		response := httptest.NewRecorder()
		Register(cfg, db).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body)))
		if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error": "ACCOUNT_EXISTS"`) {
			t.Errorf("username %q returned status=%d body=%s", username, response.Code, response.Body.String())
		}
	}
	response := httptest.NewRecorder()
	Register(cfg, db).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"username":"MiXeD-Name","email":"mixed@example.test","password":"`+password+`"}`)))
	if response.Code != http.StatusCreated {
		t.Fatalf("normalized username status=%d body=%s", response.Code, response.Body.String())
	}
	var saved model.User
	if err := db.Where("email = ?", "mixed@example.test").First(&saved).Error; err != nil || saved.Username != "mixed-name" {
		t.Fatalf("username was not stored in canonical form: user=%+v err=%v", saved, err)
	}
}

func TestRegisterLoginAndProfileHandlers(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	cfg := &config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}, Users: config.UsersConfig{Enabled: true, RegistrationMode: "open"}}

	registration := httptest.NewRecorder()
	Register(cfg, db).ServeHTTP(registration, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"username":"sample-user","email":"sample@example.test","password":"`+password+`","first_name":"Sample"}`)))
	if registration.Code != http.StatusCreated || strings.Contains(registration.Body.String(), "password_hash") {
		t.Fatalf("registration status=%d body=%s", registration.Code, registration.Body.String())
	}

	login := httptest.NewRecorder()
	Login(cfg, db).ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"identity":"SAMPLE-USER","password":"`+password+`"}`)))
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", login.Code, login.Body.String())
	}
	var envelope struct {
		Data identityTokenResponse `json:"data"`
	}
	if err := json.Unmarshal(login.Body.Bytes(), &envelope); err != nil || envelope.Data.Token == "" {
		t.Fatalf("login response has no session token: %v", err)
	}
	apiLoginToken := envelope.Data.Token
	if !strings.HasPrefix(apiLoginToken, "usr_") {
		t.Fatalf("API login token does not use the user token prefix: %q", apiLoginToken)
	}
	authenticated := httptest.NewRecorder()
	protected := middleware.Authenticate(cfg, db)(GetCurrentUser(db))
	protectedRequest := httptest.NewRequest(http.MethodGet, "/users/me", nil)
	protectedRequest.Header.Set("Authorization", "Bearer "+apiLoginToken)
	protected.ServeHTTP(authenticated, protectedRequest)
	if authenticated.Code != http.StatusOK || !strings.Contains(authenticated.Body.String(), "sample-user") {
		t.Fatalf("API login token did not authenticate: status=%d body=%s", authenticated.Code, authenticated.Body.String())
	}
	var sessionUser model.User
	if err := db.Where("username = ?", "sample-user").First(&sessionUser).Error; err != nil {
		t.Fatal(err)
	}
	oldToken, tokenErr := middleware.GenerateJWT(&sessionUser, cfg, "session", 0)
	if tokenErr != nil {
		t.Fatal(tokenErr)
	}
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: sessionUser.ID, TokenHash: model.HashSessionToken(oldToken), IPAddress: "198.51.100.19", UserAgent: "old browser", Location: "Example City", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	refreshRequest := httptest.NewRequest(http.MethodPost, "/refresh", strings.NewReader(`{"token":"`+oldToken+`"}`))
	refreshRequest.Header.Set("Content-Type", "application/json")
	refreshRequest.Header.Set("User-Agent", "new browser")
	refreshRequest.RemoteAddr = "198.51.100.20:4312"
	refreshRequest.Header.Set("X-Forwarded-For", "203.0.113.20")
	refreshed := httptest.NewRecorder()
	middleware.ProxyHeaders(cfg)(RefreshToken(cfg, db)).ServeHTTP(refreshed, refreshRequest)
	if refreshed.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", refreshed.Code, refreshed.Body.String())
	}
	if err := json.Unmarshal(refreshed.Body.Bytes(), &envelope); err != nil || envelope.Data.Token == "" || envelope.Data.Token == oldToken {
		t.Fatalf("refresh did not rotate session token: %v", err)
	}
	var activeSessions int64
	if err := db.Model(&model.UserSession{}).Where("user_id = ? AND revoked_at IS NULL", envelope.Data.User.ID).Count(&activeSessions).Error; err != nil || activeSessions != 1 {
		t.Fatalf("session rotation left %d active sessions: %v", activeSessions, err)
	}
	var refreshedSession model.UserSession
	if err := db.Where("user_id = ? AND revoked_at IS NULL", envelope.Data.User.ID).First(&refreshedSession).Error; err != nil {
		t.Fatal(err)
	}
	if refreshedSession.IPAddress != "198.51.100.19" || refreshedSession.UserAgent != "old browser" || refreshedSession.Location != "Example City" {
		t.Fatalf("refresh changed session metadata: %+v", refreshedSession)
	}
	replayed := httptest.NewRecorder()
	RefreshToken(cfg, db).ServeHTTP(replayed, httptest.NewRequest(http.MethodPost, "/refresh", strings.NewReader(`{"token":"`+oldToken+`"}`)))
	if replayed.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh token status=%d body=%s", replayed.Code, replayed.Body.String())
	}

	var user model.User
	if err := db.Where("username = ?", "sample-user").First(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	profileRequest := httptest.NewRequest(http.MethodPut, "/users/me", strings.NewReader(`{"first_name":"Updated","theme":"light"}`)).WithContext(ctx)
	profile := httptest.NewRecorder()
	UpdateCurrentUser(db).ServeHTTP(profile, profileRequest)
	if profile.Code != http.StatusOK || !strings.Contains(profile.Body.String(), `"theme": "light"`) {
		t.Fatalf("profile update status=%d body=%s", profile.Code, profile.Body.String())
	}

	passwordRequest := httptest.NewRequest(http.MethodPost, "/users/security/password", strings.NewReader(`{"current_password":"`+password+`","new_password":"`+newPassword+`","confirm_password":"`+newPassword+`"}`)).WithContext(ctx)
	passwordResponse := httptest.NewRecorder()
	ChangePassword(cfg, db).ServeHTTP(passwordResponse, passwordRequest)
	if passwordResponse.Code != http.StatusOK {
		t.Fatalf("password update status=%d body=%s", passwordResponse.Code, passwordResponse.Body.String())
	}
	if err := db.First(&user, user.ID).Error; err != nil || user.CheckPassword(newPassword) != nil {
		t.Fatalf("updated password did not verify: %v", err)
	}
}

func TestLoginWithTOTPReturnsOnlyPartialSession(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.AppSecret{}, &model.TOTPEnrollment{}, &model.PartialSession{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}}
	password := testutil.Credential(t, "")
	user := model.User{Username: "totp-login", Email: "totp-login@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	_, _, err := model.StartTOTPEnrollment(db, "user", user.ID, "casreg", user.Username)
	if err != nil {
		t.Fatal(err)
	}
	var enrollment model.TOTPEnrollment
	if err := db.Where("user_type = ? AND user_id = ?", "user", user.ID).First(&enrollment).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.TOTPSecret{}).Where("user_type = ? AND user_id = ?", "user", user.ID).Updates(map[string]any{"secret": enrollment.EncryptedSecret, "state": "active"}).Error; err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"identity":"totp-login","password":"`+password+`"}`))
	Login(cfg, db).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"requires_2fa": true`) || !strings.Contains(response.Body.String(), `"partial_token":`) || strings.Contains(response.Body.String(), `"token":`) {
		t.Fatalf("TOTP password step returned status=%d body=%s", response.Code, response.Body.String())
	}
	var sessions int64
	if err := db.Model(&model.UserSession{}).Count(&sessions).Error; err != nil || sessions != 0 {
		t.Fatalf("password step created %d full sessions: %v", sessions, err)
	}
}

func TestSharedServerLoginCreatesUserBrowserSession(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}, Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}, Users: config.UsersConfig{Enabled: true}}
	password := testutil.Credential(t, "")
	user := model.User{Username: "browser-user", Email: "browser-user@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	form := url.Values{"username": {user.Email}, "password": {password}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "text/html")
	request.Header.Set("User-Agent", "registry-test-browser")
	request.RemoteAddr = "198.51.100.25:4312"
	request.Header.Set("X-Forwarded-For", "203.0.113.25")
	response := httptest.NewRecorder()
	middleware.ProxyHeaders(cfg)(ServerLogin(cfg, db)).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users" {
		t.Fatalf("user login status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	cookie := findCookie(t, response.Result().Cookies(), middleware.UserSessionCookie)
	if cookie.Value == "" || !cookie.HttpOnly || cookie.Path != "/" {
		t.Fatalf("user session cookie has incorrect protections: %+v", cookie)
	}
	var sessions int64
	if err := db.Model(&model.UserSession{}).Where("user_id = ?", user.ID).Count(&sessions).Error; err != nil || sessions != 1 {
		t.Fatalf("shared login created %d user sessions: %v", sessions, err)
	}
	var savedSession model.UserSession
	if err := db.Where("user_id = ?", user.ID).First(&savedSession).Error; err != nil {
		t.Fatal(err)
	}
	if savedSession.IPAddress != "198.51.100.25" || savedSession.UserAgent != "registry-test-browser" || savedSession.Location != "" {
		t.Fatalf("user session metadata = %+v", savedSession)
	}
	if savedSession.TokenHash == cookie.Value || savedSession.TokenHash == "" {
		t.Fatal("user session did not store only a token hash")
	}
}

func TestAPIRecoveryCompletesPartialLoginAndConsumesKey(t *testing.T) {
	db := identityTestDB(t)
	cfg := &config.Config{Security: config.SecurityConfig{JWTSecret: testutil.Credential(t, ""), JWTExpiration: time.Hour}}
	password := testutil.Credential(t, "")
	user := model.User{Username: "recovery-login", Email: "recovery-login@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := db.Session(&gorm.Session{NewDB: true}).Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Session(&gorm.Session{NewDB: true}).Create(&model.TOTPSecret{UserType: "user", UserID: user.ID, Secret: "not-used-by-recovery", State: "active", BackupCodes: "[]"}).Error; err != nil {
		t.Fatal(err)
	}
	key := strings.ToUpper(testutil.Credential(t, "")[:10])
	key = key[:5] + "-" + key[5:]
	if err := db.Session(&gorm.Session{NewDB: true}).Create(&model.RecoveryKey{UserType: "user", UserID: user.ID, SetID: "recovery-set", KeyHash: model.HashToken(strings.ReplaceAll(strings.ToLower(key), "-", "")), State: "active", CreatedAt: time.Now().Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	Login(cfg, db).ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(`{"identity":"recovery-login","password":"`+password+`"}`)))
	var loginEnvelope struct {
		Data struct {
			PartialToken string `json:"partial_token"`
		} `json:"data"`
	}
	if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &loginEnvelope) != nil || loginEnvelope.Data.PartialToken == "" {
		t.Fatalf("password step status=%d body=%s", login.Code, login.Body.String())
	}
	body, _ := json.Marshal(map[string]string{"partial_token": loginEnvelope.Data.PartialToken, "recovery_key": key})
	response := httptest.NewRecorder()
	ServerAuthRecovery(cfg, db, true).ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/auth/recovery/use", bytes.NewReader(body)))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"remaining_keys": 0`) || !strings.Contains(response.Body.String(), `"token":`) {
		t.Fatalf("recovery completion status=%d body=%s", response.Code, response.Body.String())
	}
	var tokens int64
	if err := db.Model(&model.Token{}).Count(&tokens).Error; err != nil || tokens != 1 {
		t.Fatalf("recovery created %d API tokens: %v", tokens, err)
	}
}

func TestRegisterRejectsPrivateAndMalformedRequests(t *testing.T) {
	db := identityTestDB(t)
	privateCfg := &config.Config{Users: config.UsersConfig{Enabled: true, RegistrationMode: "private"}}
	openCfg := &config.Config{Users: config.UsersConfig{Enabled: true, RegistrationMode: "open"}}
	for _, test := range []struct {
		name   string
		config *config.Config
		body   string
		want   int
	}{
		{name: "private registration", config: privateCfg, body: `{}`, want: http.StatusNotFound},
		{name: "multi-user disabled", config: &config.Config{}, body: `{}`, want: http.StatusNotFound},
		{name: "malformed body", config: openCfg, body: `{`, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			Register(test.config, db).ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/register", bytes.NewBufferString(test.body)))
			if recorder.Code != test.want {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestRegistrationPageRendersWithoutJavaScriptAndRequiresCSRF(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "/prefix"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}, Users: config.UsersConfig{Enabled: true, RegistrationMode: "open"}}
	assets := server.Assets
	page := middleware.Security(cfg)(ServerRegistrationPage(cfg, db, assets))
	get := httptest.NewRecorder()
	getRequest := httptest.NewRequest(http.MethodGet, "/server/auth/register", nil)
	getRequest.Header.Set("Accept-Language", "ar")
	page.ServeHTTP(get, getRequest)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `action="/prefix/server/auth/register"`) || !strings.Contains(get.Body.String(), `<html lang="ar" dir="rtl"`) || !strings.Contains(get.Body.String(), `id="main-content"`) || !strings.Contains(get.Body.String(), `href="#navigation"`) || !strings.Contains(get.Body.String(), `id="navigation"`) || !strings.Contains(get.Body.String(), `rel="canonical" href="`) || !strings.Contains(get.Body.String(), `name="csrf_token"`) || !strings.Contains(get.Body.String(), `name="username"`) || !strings.Contains(get.Body.String(), `type="email"`) {
		t.Fatalf("registration page status=%d body=%s", get.Code, get.Body.String())
	}
	var csrf string
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("registration page did not issue a CSRF token")
	}
	values := url.Values{"csrf_token": {csrf}, "username": {"page-user"}, "email": {"page@example.test"}, "password": {password}}
	postRequest := httptest.NewRequest(http.MethodPost, "/server/auth/register", strings.NewReader(values.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	post := httptest.NewRecorder()
	page.ServeHTTP(post, postRequest)
	if post.Code != http.StatusSeeOther || post.Header().Get("Location") != "/prefix/server/auth/login?notice=registered" {
		t.Fatalf("registration submit status=%d location=%q body=%s", post.Code, post.Header().Get("Location"), post.Body.String())
	}
	var user model.User
	if err := db.Where("username = ?", "page-user").First(&user).Error; err != nil || user.PasswordHash == "" {
		t.Fatalf("registration page did not create the account: err=%v user=%+v", err, user)
	}
	privateCfg := &config.Config{Users: config.UsersConfig{Enabled: true, RegistrationMode: "private"}}
	private := httptest.NewRecorder()
	ServerRegistrationPage(privateCfg, db, assets).ServeHTTP(private, httptest.NewRequest(http.MethodGet, "/server/auth/register", nil))
	if private.Code != http.StatusNotFound {
		t.Fatalf("private registration page status=%d, want 404", private.Code)
	}
}
