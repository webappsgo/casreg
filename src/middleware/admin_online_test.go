package middleware

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminAuthenticateProvidesActiveAdminUsernamesOnly(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-online?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.AdminNotification{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	admins := []model.ServerAdmin{
		{Username: "alpha", PasswordHash: "hash", IsActive: true},
		{Username: "beta", PasswordHash: "hash", IsActive: true},
		{Username: "disabled", PasswordHash: "hash", IsActive: false},
		{Username: "locked", PasswordHash: "hash", IsActive: true, LockedUntil: timePtr(now.Add(time.Hour))},
	}
	for index := range admins {
		if err := db.Create(&admins[index]).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, admin := range admins {
		expiresAt := now.Add(time.Hour)
		if admin.Username == "disabled" {
			expiresAt = now.Add(-time.Hour)
		}
		if err := db.Create(&model.AdminSession{AdminID: admin.ID, TokenHash: model.HashSessionToken("session-" + admin.Username), ExpiresAt: expiresAt}).Error; err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	var got OnlineAdmins
	handler := AdminAuthenticate(cfg, db)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = GetOnlineAdmins(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.AddCookie(&http.Cookie{Name: AdminSessionCookie, Value: "session-alpha"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if got.Count != 2 || !reflect.DeepEqual(got.Usernames, []string{"alpha", "beta"}) {
		t.Fatalf("online admins = %+v, want count 2 and usernames alpha, beta", got)
	}
}

func timePtr(value time.Time) *time.Time { return &value }
