package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func inviteTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Invite{}, &model.User{}, &model.EmailVerification{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func TestUserInviteAPIValidatesAndConsumesHashOnlyInvitation(t *testing.T) {
	db := inviteTestDB(t)
	token := "valid-user-invite-token"
	expires := time.Now().UTC().Add(time.Hour)
	invite := model.Invite{Kind: model.InviteKindUser, Username: "invited-user", TokenHash: model.HashToken(token), MaxUses: 1, ExpiresAt: &expires, CreatedBy: 1}
	if err := db.Create(&invite).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/v1/server/auth/invite/user/{token}", UserInviteAPI(&config.Config{}, db))
	router.Post("/api/v1/server/auth/invite/user/{token}", UserInviteAPI(&config.Config{}, db))
	get := httptest.NewRecorder()
	router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/user/"+token, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"username": "invited-user"`) {
		t.Fatalf("invite validation status=%d body=%s", get.Code, get.Body.String())
	}
	post := httptest.NewRecorder()
	router.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/user/"+token, strings.NewReader(`{"email":"invited@example.test","password":"Valid-pass-123"}`)))
	if post.Code != http.StatusCreated {
		t.Fatalf("invite acceptance status=%d body=%s", post.Code, post.Body.String())
	}
	var user model.User
	if err := db.Where("username = ?", "invited-user").First(&user).Error; err != nil || !user.IsActive || !user.EmailVerified || user.PasswordHash == "" {
		t.Fatalf("invited account=%+v error=%v", user, err)
	}
	var saved model.Invite
	if err := db.First(&saved, invite.ID).Error; err != nil || saved.TokenHash != model.HashToken(token) || saved.UsedAt == nil {
		t.Fatalf("consumed invitation=%+v error=%v", saved, err)
	}
	replay := httptest.NewRecorder()
	router.ServeHTTP(replay, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/user/"+token, strings.NewReader(`{"email":"other@example.test","password":"Valid-pass-123"}`)))
	if replay.Code != http.StatusNotFound || strings.Contains(replay.Body.String(), token) {
		t.Fatalf("invite replay status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func TestServerInviteAPIAllowsBoundedOrUnlimitedUse(t *testing.T) {
	db := inviteTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	token := "valid-server-invite-token"
	invite := model.Invite{Kind: model.InviteKindServer, TokenHash: model.HashToken(token), MaxUses: 1, CreatedBy: 1}
	if err := db.Create(&invite).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/v1/server/auth/invite/server/{token}", ServerInviteAPI(&config.Config{}, db))
	router.Post("/api/v1/server/auth/invite/server/{token}", ServerInviteAPI(&config.Config{}, db))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/server/"+token, nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid": true`) {
		t.Fatalf("server invite validation status=%d body=%s", response.Code, response.Body.String())
	}
	post := httptest.NewRecorder()
	router.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/invite/server/"+token, strings.NewReader(`{"username":"invited-admin","email":"admin@example.test","password":"Valid-pass-123"}`)))
	if post.Code != http.StatusCreated {
		t.Fatalf("server invite acceptance status=%d body=%s", post.Code, post.Body.String())
	}
	var admin model.ServerAdmin
	if err := db.Where("username = ?", "invited-admin").First(&admin).Error; err != nil || admin.PasswordHash == "" || !admin.IsActive {
		t.Fatalf("invited server administrator=%+v error=%v", admin, err)
	}
}
