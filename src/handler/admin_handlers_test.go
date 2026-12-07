package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestAdminUserCreationUsesOneTimeActivationAndMaskedData(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-users-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.UserActivation{}, &model.UserActivity{}, &model.UserSession{}, &model.UserDeletion{}, &model.PasswordHistory{}, &model.PartialSession{}, &model.Token{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	router := chi.NewRouter()
	router.Post("/users", AdminCreateUser(&config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}, db))
	router.Handle("/activate/{token}", UserActivationAPI(db))
	invalid := httptest.NewRecorder()
	invalidRequest := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"username":"valid-name","email":"invalid","role":"user"}`))
	invalidRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(invalid, invalidRequest)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid create status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	created := httptest.NewRecorder()
	createRequest := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"username":"valid-name","email":"valid@example.test","role":"user"}`))
	createRequest.Header.Set("Content-Type", "application/json")
	createRequest.Host = "attacker.example.com"
	router.ServeHTTP(created, createRequest)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var response struct {
		Data struct {
			ID            uint   `json:"id"`
			Status        string `json:"status"`
			Email         string `json:"email"`
			ActivationURL string `json:"activation_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.ID == 0 || response.Data.Status != "pending_activation" || response.Data.Email != "v***d@e******.test" || response.Data.ActivationURL == "" {
		t.Fatalf("unexpected create response: %+v", response.Data)
	}
	if !strings.HasPrefix(response.Data.ActivationURL, "https://registry.example.com/") || strings.Contains(response.Data.ActivationURL, "attacker.example.com") {
		t.Fatalf("activation URL did not use the configured public origin: %q", response.Data.ActivationURL)
	}
	var user model.User
	if err := db.First(&user, response.Data.ID).Error; err != nil {
		t.Fatal(err)
	}
	if user.PasswordHash != "" || user.IsActive || user.Status != "pending_activation" {
		t.Fatalf("created account is not pending activation: %+v", user)
	}
	withoutOrigin := httptest.NewRecorder()
	requestWithoutOrigin := httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"username":"second-user","email":"second@example.test","role":"user"}`))
	requestWithoutOrigin.Header.Set("Content-Type", "application/json")
	AdminCreateUser(&config.Config{}, db)(withoutOrigin, requestWithoutOrigin)
	if withoutOrigin.Code != http.StatusServiceUnavailable {
		t.Fatalf("create without public origin status=%d body=%s", withoutOrigin.Code, withoutOrigin.Body.String())
	}
	var users int64
	if err := db.Model(&model.User{}).Count(&users).Error; err != nil || users != 1 {
		t.Fatalf("account was created without a public origin: count=%d err=%v", users, err)
	}
	var activation model.UserActivation
	if err := db.Where("user_id = ?", user.ID).First(&activation).Error; err != nil {
		t.Fatal(err)
	}
	if activation.ExpiresAt.Sub(activation.CreatedAt) != 24*time.Hour {
		t.Fatalf("activation lifetime = %s, want 24h", activation.ExpiresAt.Sub(activation.CreatedAt))
	}
	if strings.Contains(response.Data.ActivationURL, activation.TokenHash) {
		t.Fatal("activation URL contains the stored token hash")
	}
	token := response.Data.ActivationURL[strings.LastIndex(response.Data.ActivationURL, "/")+1:]
	get := httptest.NewRecorder()
	router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/activate/"+token, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"valid"`) {
		t.Fatalf("activation GET status=%d body=%s", get.Code, get.Body.String())
	}
	request := httptest.NewRequest(http.MethodPost, "/activate/"+token, strings.NewReader(`{"password":"`+password+`"}`))
	request.Header.Set("Content-Type", "application/json")
	activated := httptest.NewRecorder()
	router.ServeHTTP(activated, request)
	if activated.Code != http.StatusOK {
		t.Fatalf("activation POST status=%d body=%s", activated.Code, activated.Body.String())
	}
	if err := db.First(&user, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !user.IsActive || user.Status != "active" || user.PasswordChangedAt == nil || !user.MustChangePassword || user.CheckPassword(password) != nil {
		t.Fatalf("activation did not complete account: %+v", user)
	}
	again := httptest.NewRecorder()
	againRequest := httptest.NewRequest(http.MethodPost, "/activate/"+token, strings.NewReader(`{"password":"`+password+`"}`))
	againRequest.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(again, againRequest)
	if again.Code != http.StatusNotFound {
		t.Fatalf("consumed activation token status=%d", again.Code)
	}
}

func TestActivationPageProtectsOneTimeTokensAndUsesGenericNotFound(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:activation-page-not-found-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.UserActivation{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	router := chi.NewRouter()
	router.Use(middleware.Security(cfg))
	router.Handle("/server/auth/activate/{token}", UserActivationPageWithConfig(cfg, db, server.Assets))
	token := testutil.Credential(t, "")
	digest := sha256.Sum256([]byte(token))
	if err := db.Create(&model.UserActivation{TokenHash: hex.EncodeToString(digest[:]), UserID: 1, ExpiresAt: time.Now().UTC().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	validRequest := httptest.NewRequest(http.MethodGet, "/server/auth/activate/"+token, nil)
	validResponse := httptest.NewRecorder()
	router.ServeHTTP(validResponse, validRequest)
	if validResponse.Code != http.StatusOK || validResponse.Header().Get("Cache-Control") != "no-store" || validResponse.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(validResponse.Body.String(), `<html lang="en" dir="ltr"`) || !strings.Contains(validResponse.Body.String(), `action="/server/auth/activate/`+token+`"`) || !strings.Contains(validResponse.Body.String(), `name="csrf_token"`) {
		t.Fatalf("valid activation page status=%d headers=%v body=%s", validResponse.Code, validResponse.Header(), validResponse.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "/server/auth/activate/invalid-one-time-token", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(response.Body.String(), "404") || strings.Contains(response.Body.String(), "invalid-one-time-token") {
		t.Fatalf("invalid activation response status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	methodResponse := httptest.NewRecorder()
	methodRequest := httptest.NewRequest(http.MethodPut, "/server/auth/activate/invalid-one-time-token", nil)
	for _, cookie := range validResponse.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			methodRequest.AddCookie(cookie)
			methodRequest.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	router.ServeHTTP(methodResponse, methodRequest)
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Fatalf("unsupported activation method response status=%d allow=%q", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}
}

func TestActivationURLOriginUsesConfiguredDomainAndTrustedProxy(t *testing.T) {
	cfg := &config.Config{}
	t.Setenv("DOMAIN", "localhost, invalid, registry.example.com")
	request := httptest.NewRequest(http.MethodPost, "/users", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	request.Header.Set("X-Forwarded-Proto", "http")
	origin, ok := activationURLOrigin(cfg, request)
	if !ok || origin != "http://registry.example.com" {
		t.Fatalf("untrusted proxy origin = %q, %t", origin, ok)
	}
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("X-Forwarded-Host", "attacker.example.com")
	origin, ok = activationURLOrigin(cfg, request)
	if !ok || origin != "http://registry.example.com" {
		t.Fatalf("trusted proxy origin = %q, %t", origin, ok)
	}
	t.Setenv("DOMAIN", "localhost,127.0.0.1")
	if origin, ok := activationURLOrigin(cfg, request); ok {
		t.Fatalf("invalid DOMAIN origin = %q, want unavailable", origin)
	}
	t.Setenv("DOMAIN", "")
	cfg.Server.PublicOrigin = "http://registry.example.com"
	if origin, ok := activationURLOrigin(cfg, request); ok {
		t.Fatalf("clearnet activation accepted non-HTTPS public origin %q", origin)
	}
	cfg.Server.PublicOrigin = "https://registry.example.com"
	if origin, ok := activationURLOrigin(cfg, request); !ok || origin != "https://registry.example.com" {
		t.Fatalf("configured HTTPS activation origin = %q, %t", origin, ok)
	}
}

func TestAdminModerationMasksEmailAndDisablesSessions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:moderation-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.TOTPSecret{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "moderated-user", Email: "person@example.test", PasswordHash: "test-hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Handle("/users/{id}", AdminModerateUser(&config.Config{}, db))
	router.Post("/users/{id}/disable", AdminUserAccess(&config.Config{}, db, false))
	id := strconv.FormatUint(uint64(user.ID), 10)
	read := httptest.NewRecorder()
	router.ServeHTTP(read, httptest.NewRequest(http.MethodGet, "/users/"+id, nil))
	if read.Code != http.StatusOK || strings.Contains(read.Body.String(), user.Email) || !strings.Contains(read.Body.String(), "p****n@e******.test") {
		t.Fatalf("moderation detail did not mask email: %d %s", read.Code, read.Body.String())
	}
	disabled := httptest.NewRecorder()
	router.ServeHTTP(disabled, httptest.NewRequest(http.MethodPost, "/users/"+id+"/disable", nil))
	if disabled.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	var stored model.User
	if err := db.First(&stored, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	var sessions int64
	if err := db.Model(&model.UserSession{}).Where("user_id = ? AND revoked_at IS NULL", user.ID).Count(&sessions).Error; err != nil {
		t.Fatal(err)
	}
	if stored.IsActive || stored.Status != "disabled" || sessions != 0 {
		t.Fatalf("disable did not revoke access: user=%+v activeSessions=%d", stored, sessions)
	}
}

func TestAdminModerationUpdatesAndRevokesWithAudit(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:moderation-actions-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.UserDeletion{}, &model.AuditLog{}, &model.ServerAdmin{}, &model.AdminSession{}, &model.PartialSession{}, &model.OrganizationMember{}); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Organization{}); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.OrganizationMember{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "action-user", Email: "action@example.test", PasswordHash: "test-hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "action-operator", PasswordHash: "test-hash", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	adminToken := testutil.Credential(t, "adm_")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(adminToken), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Handle("/users/{id}", AdminModerateUser(&config.Config{}, db))
	router.Post("/users/{id}/disable", AdminUserAccess(&config.Config{}, db, false))
	router.Post("/users/{id}/enable", AdminUserAccess(&config.Config{}, db, true))
	router.Post("/users/{id}/sessions/revoke", AdminRevokeUserSessions(&config.Config{}, db))
	id := strconv.FormatUint(uint64(user.ID), 10)
	request := httptest.NewRequest(http.MethodPatch, "/users/"+id, strings.NewReader(`{"first_name":"Updated"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	updated := httptest.NewRecorder()
	router.ServeHTTP(updated, request)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"email": "a****n@e******.test"`) {
		t.Fatalf("moderation PATCH status=%d body=%s", updated.Code, updated.Body.String())
	}
	disabledRequest := httptest.NewRequest(http.MethodPost, "/users/"+id+"/disable", nil)
	disabledRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	disabled := httptest.NewRecorder()
	router.ServeHTTP(disabled, disabledRequest)
	if disabled.Code != http.StatusOK || !strings.Contains(disabled.Body.String(), `"changed": true`) || !strings.Contains(disabled.Body.String(), `"active_sessions_revoked": 1`) {
		t.Fatalf("disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	repeatedRequest := httptest.NewRequest(http.MethodPost, "/users/"+id+"/disable", nil)
	repeatedRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	repeated := httptest.NewRecorder()
	router.ServeHTTP(repeated, repeatedRequest)
	if repeated.Code != http.StatusOK || !strings.Contains(repeated.Body.String(), `"changed": false`) {
		t.Fatalf("repeated disable status=%d body=%s", repeated.Code, repeated.Body.String())
	}
	var auditCount int64
	if err := db.Model(&model.AuditLog{}).Where("entity_id = ? AND action = ?", user.ID, "disable_user").Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("idempotent disable audit count=%d err=%v", auditCount, err)
	}
	enableRequest := httptest.NewRequest(http.MethodPost, "/users/"+id+"/enable", nil)
	enableRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	enabled := httptest.NewRecorder()
	router.ServeHTTP(enabled, enableRequest)
	if enabled.Code != http.StatusOK || !strings.Contains(enabled.Body.String(), `"status": "active"`) {
		t.Fatalf("enable status=%d body=%s", enabled.Code, enabled.Body.String())
	}
	if err := db.Create(&model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/users/"+id+"/sessions/revoke", nil)
	revokeRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	revoked := httptest.NewRecorder()
	router.ServeHTTP(revoked, revokeRequest)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"revoked": 1`) {
		t.Fatalf("revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	missing := httptest.NewRecorder()
	missingRequest := httptest.NewRequest(http.MethodGet, "/users/999999", nil)
	missingRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	router.ServeHTTP(missing, missingRequest)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing user detail status=%d", missing.Code)
	}
}

func TestAdminDeleteSchedulesRemovalAndRecordsActor(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:moderation-delete-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserSession{}, &model.UserDeletion{}, &model.AuditLog{}, &model.ServerAdmin{}, &model.AdminSession{}, &model.PartialSession{}, &model.Organization{}, &model.OrganizationMember{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "delete-me", Email: "delete@example.test", PasswordHash: "test-hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", PasswordHash: "test-hash", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	adminToken := testutil.Credential(t, "adm_")
	if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken(adminToken), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Delete("/users/{id}", AdminModerateUser(&config.Config{}, db))
	body := `{"confirm":true,"username":"delete-me","reason":"Account deletion requested by the account owner."}`
	request := httptest.NewRequest(http.MethodDelete, "/users/"+strconv.FormatUint(uint64(user.ID), 10), strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"purge_after"`) {
		t.Fatalf("delete status=%d body=%s", response.Code, response.Body.String())
	}
	if err := db.First(&user, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	if user.IsActive || user.Status != "deleted" || user.DeletionScheduledAt == nil || time.Until(*user.DeletionScheduledAt) < 29*24*time.Hour {
		t.Fatalf("delete did not disable and schedule account: %+v", user)
	}
	var deletion model.UserDeletion
	if err := db.Where("user_id = ?", user.ID).First(&deletion).Error; err != nil || deletion.ActorID != admin.ID || deletion.Reason == "" {
		t.Fatalf("deletion record mismatch: %+v err=%v", deletion, err)
	}
	var audit model.AuditLog
	if err := db.Where("entity_id = ? AND action = ?", user.ID, "schedule_user_deletion").First(&audit).Error; err != nil || audit.ActorKind != "admin" || audit.ActorID != admin.ID {
		t.Fatalf("deletion audit mismatch: %+v err=%v", audit, err)
	}
}

func TestAdminStatsAndCleanup(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-stats-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.Registry{}, &model.Repository{}, &model.Ticket{}, &model.Token{}, &model.AdminSession{}, &model.BlobUpload{}); err != nil {
		t.Fatal(err)
	}
	stats := httptest.NewRecorder()
	AdminSystemStats(&config.Config{Database: config.DatabaseConfig{Type: "sqlite"}, Storage: config.StorageConfig{Backend: "local"}}, db, nil).ServeHTTP(stats, httptest.NewRequest(http.MethodGet, "/", nil))
	if stats.Code != http.StatusOK || !strings.Contains(stats.Body.String(), `"go_version"`) {
		t.Fatalf("stats status=%d body=%s", stats.Code, stats.Body.String())
	}
	cleanup := httptest.NewRecorder()
	AdminCleanup(db, nil).ServeHTTP(cleanup, httptest.NewRequest(http.MethodPost, "/", nil))
	if cleanup.Code != http.StatusOK {
		t.Fatalf("cleanup status=%d body=%s", cleanup.Code, cleanup.Body.String())
	}
}

func TestAdminListsReturnSafeOrderedPagesAndClampLimits(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}, &model.Ticket{}); err != nil {
		t.Fatal(err)
	}
	for index, username := range []string{"first-user", "second-user", "third-user"} {
		if err := db.Exec("INSERT INTO users (username, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?)", username, username+"@example.test", "do-not-return-this", model.RoleUser, true).Error; err != nil {
			t.Fatal(err)
		}
		var userID uint
		if err := db.Session(&gorm.Session{NewDB: true}).Raw("SELECT id FROM users WHERE username = ?", username).Scan(&userID).Error; err != nil {
			t.Fatal(err)
		}
		organizationName := "org-" + strconv.Itoa(index)
		if err := db.Exec("INSERT INTO organizations (name, display_name, visibility, status) VALUES (?, ?, ?, ?)", organizationName, "Organization "+strconv.Itoa(index), model.VisibilityPublic, "active").Error; err != nil {
			t.Fatal(err)
		}
		registryName := "registry-" + strconv.Itoa(index)
		if err := db.Exec("INSERT INTO registries (name, owner_type, owner_id, visibility) VALUES (?, ?, ?, ?)", registryName, "user", userID, model.VisibilityPrivate).Error; err != nil {
			t.Fatal(err)
		}
	}
	users := httptest.NewRecorder()
	AdminListUsers(db).ServeHTTP(users, httptest.NewRequest(http.MethodGet, "/users?page=2&limit=1", nil))
	if users.Code != http.StatusOK {
		t.Fatalf("user list status=%d body=%s", users.Code, users.Body.String())
	}
	var userResponse struct {
		Data []struct {
			Username string `json:"username"`
			Email    string `json:"email"`
		} `json:"data"`
	}
	if err := json.Unmarshal(users.Body.Bytes(), &userResponse); err != nil {
		t.Fatal(err)
	}
	if len(userResponse.Data) != 1 || userResponse.Data[0].Username != "second-user" || userResponse.Data[0].Email != "s*********r@e******.test" {
		t.Fatalf("user list page is not ordered or masked: %+v", userResponse.Data)
	}
	if strings.Contains(users.Body.String(), "do-not-return-this") || strings.Contains(users.Body.String(), "second-user@example.test") {
		t.Fatalf("user list leaked a secret or full email: %s", users.Body.String())
	}
	organizations := httptest.NewRecorder()
	AdminListOrganizations(db).ServeHTTP(organizations, httptest.NewRequest(http.MethodGet, "/organizations?page=2&limit=1", nil))
	if organizations.Code != http.StatusOK || !strings.Contains(organizations.Body.String(), "org-1") || strings.Contains(organizations.Body.String(), "org-0") {
		t.Fatalf("organization pagination status=%d body=%s", organizations.Code, organizations.Body.String())
	}
	registries := httptest.NewRecorder()
	AdminListRegistries(db).ServeHTTP(registries, httptest.NewRequest(http.MethodGet, "/registries?page=2&limit=1", nil))
	if registries.Code != http.StatusOK || !strings.Contains(registries.Body.String(), "registry-1") || strings.Contains(registries.Body.String(), "registry-0") {
		t.Fatalf("registry page status=%d body=%s", registries.Code, registries.Body.String())
	}
	empty := httptest.NewRecorder()
	AdminListUsers(db).ServeHTTP(empty, httptest.NewRequest(http.MethodGet, "/users?page=-2&limit=0", nil))
	if empty.Code != http.StatusOK || strings.Count(empty.Body.String(), `"username"`) != 3 {
		t.Fatalf("invalid pagination did not fall back to the first default-sized page: status=%d body=%s", empty.Code, empty.Body.String())
	}
	_, limit := requestPage(httptest.NewRequest(http.MethodGet, "/users?page=1&limit=999", nil))
	if limit != 100 {
		t.Fatalf("pagination limit = %d, want maximum 100", limit)
	}
}

func TestAdminListUsersReturnsSafeErrorWhenDatabaseIsUnavailable(t *testing.T) {
	db := identityTestDB(t)
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	AdminListUsers(db).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/users", nil))
	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "database is closed") || !strings.Contains(response.Body.String(), "The server encountered an internal error.") {
		t.Fatalf("database failure was not returned safely: status=%d body=%s", response.Code, response.Body.String())
	}
}
