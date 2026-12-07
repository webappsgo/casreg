package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminIPSecurityPagesRenderAndCreateManualBlock(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	lockedUntil := time.Now().UTC().Add(time.Hour)
	user := model.User{Username: "private-user", Email: "private@example.test", PasswordHash: "hash", Role: model.RoleUser, LockedUntil: &lockedUntil}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	blockedPath := "/server/administration/security/blocked-ips"
	allowlistPath := "/server/administration/security/allowlist"
	lockedPath := "/server/administration/security/locked-accounts"
	router.Get(blockedPath, AdminBlockedIPsPage(cfg, db, server.Assets, ""))
	router.Post(blockedPath, AdminBlockedIPsPage(cfg, db, server.Assets, "create-block"))
	router.Get(allowlistPath, AdminAllowlistPage(cfg, db, server.Assets, ""))
	router.Get(lockedPath, AdminLockedAccountsPage(cfg, db, server.Assets, ""))
	page := middleware.Security(cfg)(middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router)))
	request := func(method, path string, body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, body)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		res := httptest.NewRecorder()
		page.ServeHTTP(res, req)
		return res
	}
	for _, check := range []struct{ path, text string }{
		{blockedPath, "Blocked IP addresses"},
		{allowlistPath, "IP allowlist"},
		{lockedPath, "Locked accounts"},
	} {
		response := request(http.MethodGet, check.path, nil)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), check.text) || !strings.Contains(response.Body.String(), `name="csrf_token"`) {
			t.Fatalf("GET %s status=%d body=%s", check.path, response.Code, response.Body.String())
		}
		if check.path == lockedPath && (strings.Contains(response.Body.String(), user.Username) || !strings.Contains(response.Body.String(), "User")) {
			t.Fatalf("locked account page exposed account details or omitted account type: %s", response.Body.String())
		}
	}
	get := request(http.MethodGet, blockedPath, nil)
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(get.Body.String())
	if len(csrf) != 2 || len(get.Result().Cookies()) == 0 {
		t.Fatalf("blocked-IP form did not receive a CSRF token: %s", get.Body.String())
	}
	values := url.Values{"ip": {"192.0.2.18"}, "reason": {"manual review"}, "duration": {"1h"}, "csrf_token": {csrf[1]}}
	post := httptest.NewRequest(http.MethodPost, blockedPath, strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	post.AddCookie(get.Result().Cookies()[0])
	response := httptest.NewRecorder()
	page.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=updated") {
		t.Fatalf("manual block POST status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var block model.IPBlock
	if err := db.Where("network = ?", "192.0.2.18/32").First(&block).Error; err != nil || block.Reason != "manual review" || block.ExpiresAt == nil {
		t.Fatalf("manual block was not stored with the submitted fields: %+v error=%v admin=%d", block, err, admin.ID)
	}
}
