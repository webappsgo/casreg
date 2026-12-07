package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestServerAdminsPageAndOneTimeInviteURL(t *testing.T) {
	db, cfg, session, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.Invite{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg.Security.JWTSecret = "test-invite-reveal-key"
	router := chi.NewRouter()
	router.Get("/server/administration/admins", ServerAdminsPage(cfg, db, os.DirFS("..")))
	router.Get("/server/administration/admins/invite", ServerAdminInvitesPage(cfg, db, os.DirFS("..")))
	page := protectedAdminPage(cfg, db, router)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/admins", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Your account") || !strings.Contains(response.Body.String(), "administrator accounts") || strings.Contains(response.Body.String(), "Create invitation") {
		t.Fatalf("admins page status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/admins/invite", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Invite an administrator") || !strings.Contains(response.Body.String(), `name="csrf_token"`) {
		t.Fatalf("admin invites page status=%d body=%s", response.Code, response.Body.String())
	}
	expiry := time.Now().UTC().Add(time.Hour)
	ciphertext, err := sealInviteReveal(cfg, "https://registry.example.com/server/auth/invite/server/one-time")
	if err != nil {
		t.Fatal(err)
	}
	invite := model.Invite{Kind: model.InviteKindServer, TokenHash: model.HashToken("secret-token"), RevealCiphertext: ciphertext, MaxUses: 1, ExpiresAt: &expiry, CreatedBy: admin.ID}
	if err := db.Create(&invite).Error; err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/admins/invite", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	request.AddCookie(&http.Cookie{Name: "invite_reveal_" + strconv.FormatUint(uint64(invite.ID), 10), Value: "1"})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "https://registry.example.com/server/auth/invite/server/one-time") || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("revealed page status=%d body=%s", response.Code, response.Body.String())
	}
	var saved model.Invite
	if err := db.First(&saved, invite.ID).Error; err != nil || saved.RevealCiphertext != "" {
		t.Fatalf("invite reveal was not consumed: %+v err=%v", saved, err)
	}
}

func TestAdminServerInvitesAPIIsOwnerScopedAndOmitsSecrets(t *testing.T) {
	db := inviteTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	admins := []model.ServerAdmin{{Username: "first-admin", IsActive: true}, {Username: "second-admin", IsActive: true}}
	if err := db.Create(&admins).Error; err != nil {
		t.Fatal(err)
	}
	tokens := []string{"adm_first_invite_owner_token", "adm_second_invite_owner_token"}
	for index, admin := range admins {
		if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(tokens[index]), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
			t.Fatal(err)
		}
	}
	invites := []model.Invite{
		{Kind: model.InviteKindServer, TokenHash: model.HashToken("first-secret-token"), MaxUses: 2, CreatedBy: admins[0].ID},
		{Kind: model.InviteKindServer, TokenHash: model.HashToken("second-secret-token"), MaxUses: 1, CreatedBy: admins[1].ID},
	}
	if err := db.Create(&invites).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	router.Use(middleware.RequireServerAdmin)
	router.Get("/api/v1/server/administration/admins/invites", AdminServerInvitesAPI(db))
	router.Delete("/api/v1/server/administration/admins/invites/{id}", AdminServerInvitesAPI(db))
	request := func(token, method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	list := request(tokens[0], http.MethodGet, "/api/v1/server/administration/admins/invites")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"id": `+strconv.FormatUint(uint64(invites[0].ID), 10)+`,`) || strings.Contains(list.Body.String(), `"id": `+strconv.FormatUint(uint64(invites[1].ID), 10)+`,`) || strings.Contains(list.Body.String(), "first-secret-token") || strings.Contains(list.Body.String(), "token_hash") || strings.Contains(list.Body.String(), "created_by") {
		t.Fatalf("invite list leaked another admin or a secret: status=%d body=%s", list.Code, list.Body.String())
	}
	foreign := request(tokens[0], http.MethodDelete, "/api/v1/server/administration/admins/invites/"+strconv.FormatUint(uint64(invites[1].ID), 10))
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("foreign invite revoke status=%d body=%s", foreign.Code, foreign.Body.String())
	}
	revoked := request(tokens[0], http.MethodDelete, "/api/v1/server/administration/admins/invites/"+strconv.FormatUint(uint64(invites[0].ID), 10))
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"status": "revoked"`) {
		t.Fatalf("owned invite revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	var saved model.Invite
	if err := db.First(&saved, invites[0].ID).Error; err != nil || saved.RevokedAt == nil {
		t.Fatalf("owned invite was not revoked: invite=%+v error=%v", saved, err)
	}
}

func TestInviteAcceptancePageDoesNotConsumeOnGet(t *testing.T) {
	db := inviteTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	token := "view-only-token"
	expires := time.Now().UTC().Add(time.Hour)
	invite := model.Invite{Kind: model.InviteKindServer, TokenHash: model.HashToken(token), MaxUses: 1, ExpiresAt: &expires, CreatedBy: 1}
	if err := db.Create(&invite).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/auth/invite/server/{token}", InviteAcceptancePage(nil, db, os.DirFS(".."), model.InviteKindServer))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/auth/invite/server/"+token, nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="csrf_token"`) || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("invite page status=%d body=%s", response.Code, response.Body.String())
	}
	var saved model.Invite
	if err := db.First(&saved, invite.ID).Error; err != nil || saved.UseCount != 0 {
		t.Fatalf("GET consumed invite: %+v err=%v", saved, err)
	}
}

func TestUserInvitesPageIncludesCSRFCreateAndRevokeForms(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.Users.Enabled = true
	if err := db.AutoMigrate(&model.Invite{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/users/invites", UserInvitesPage(cfg, db, os.DirFS("..")))
	page := protectedAdminPage(cfg, db, router)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/users/invites", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	for _, want := range []string{"Create invitation", `name="csrf_token"`, `action="/server/administration/users/invites"`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Errorf("user invites page status=%d lacks %q", response.Code, want)
		}
	}
}

func TestInviteExpiryLabelUsesRequestedTimezone(t *testing.T) {
	expiry := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := inviteExpiryLabel(req, &expiry, "en", "Asia/Tokyo", false); got != "01/01/2025 8:30 AM" {
		t.Fatalf("Tokyo invite expiry label = %q", got)
	}
	if got := inviteExpiryLabel(req, &expiry, "en", "Asia/Tokyo", true); got != "12/31/2024 11:30 PM" {
		t.Fatalf("Tor invite expiry label = %q", got)
	}
}
