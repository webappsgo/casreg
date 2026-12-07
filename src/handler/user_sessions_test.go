package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestUserSessionsAPIListsAndRevokesOnlyOwnedSessions(t *testing.T) {
	db := identityTestDB(t)
	password := testutil.Credential(t, "")
	user := model.User{Username: "sessions-user", Email: "sessions-user@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	other := model.User{Username: "other-session-user", Email: "other-session-user@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	for _, account := range []*model.User{&user, &other} {
		if err := account.SetPassword(password); err != nil {
			t.Fatal(err)
		}
		if err := db.Create(account).Error; err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	ownedToken := testutil.Credential(t, "")
	foreignToken := testutil.Credential(t, "")
	owned := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(ownedToken), IPAddress: "198.51.100.31", UserAgent: "owner browser", Location: "Example City", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}
	foreign := model.UserSession{UserID: other.ID, TokenHash: model.HashSessionToken(foreignToken), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&owned).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&foreign).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	list := httptest.NewRecorder()
	UserSessionsAPI(db, false).ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/sessions", nil).WithContext(ctx))
	var listed struct {
		Data struct {
			Sessions []userSessionAPIItem `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if list.Code != http.StatusOK || len(listed.Data.Sessions) != 1 || listed.Data.Sessions[0].ID != owned.ID || listed.Data.Sessions[0].IPAddress != owned.IPAddress || listed.Data.Sessions[0].UserAgent != owned.UserAgent || listed.Data.Sessions[0].Location != owned.Location || strings.Contains(list.Body.String(), ownedToken) {
		t.Fatalf("session list status=%d body=%s", list.Code, list.Body.String())
	}
	revoke := chi.NewRouter()
	revoke.Delete("/sessions/{session_id}", UserSessionsAPI(db, true))
	request := httptest.NewRequest(http.MethodDelete, "/sessions/"+strconvUint(uint64(owned.ID)), nil).WithContext(ctx)
	response := httptest.NewRecorder()
	revoke.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("owned revoke status=%d body=%s", response.Code, response.Body.String())
	}
	var revoked model.UserSession
	if err := db.First(&revoked, owned.ID).Error; err != nil || revoked.RevokedAt == nil {
		t.Fatalf("owned session was not revoked: %v", err)
	}
	request = httptest.NewRequest(http.MethodDelete, "/sessions/"+strconvUint(uint64(foreign.ID)), nil).WithContext(ctx)
	response = httptest.NewRecorder()
	revoke.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("foreign revoke status=%d body=%s", response.Code, response.Body.String())
	}
	if err := db.First(&foreign, foreign.ID).Error; err != nil || foreign.RevokedAt != nil {
		t.Fatalf("foreign session was changed: %v", err)
	}
}

func TestUserSessionsPageRendersAndRevokesCurrentSession(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "sessions-page", Email: "sessions-page@example.test", Role: model.RoleUser, IsActive: true, Status: "active", Timezone: "Asia/Tokyo"}
	if err := user.SetPassword(testutil.Credential(t, "")); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sessionToken := testutil.Credential(t, "")
	session := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(sessionToken), IPAddress: "198.51.100.32", UserAgent: "session-page-browser", Location: "Example City", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	page := UserSessionsPage(&config.Config{Application: config.ApplicationConfig{Name: "casreg"}}, db, server.Assets)
	router := chi.NewRouter()
	router.Get("/users/security/sessions", page)
	router.Post("/users/security/sessions/{session_id}/revoke", page)
	request := httptest.NewRequest(http.MethodGet, "/users/security/sessions", nil).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	request.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "ar"})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test-csrf"})
	get := httptest.NewRecorder()
	router.ServeHTTP(get, request)
	body := get.Body.String()
	if get.Code != http.StatusOK || get.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(body, `<html lang="ar" dir="rtl"`) ||
		!strings.Contains(body, "الجلسات النشطة") ||
		!strings.Contains(body, `action="/users/security/sessions/`) ||
		!strings.Contains(body, `name="csrf_token" value="test-csrf"`) ||
		!strings.Contains(body, "<details>") ||
		!strings.Contains(body, "198.51.100.32") ||
		!strings.Contains(body, "session-page-browser") ||
		!strings.Contains(body, "Example City") ||
		!strings.Contains(body, i18n.FormatTimeForRequest(now, "ar", user.Timezone, false)) ||
		strings.Contains(body, "onclick=") {
		t.Fatalf("sessions page GET status=%d cache=%q", get.Code, get.Header().Get("Cache-Control"))
	}
	form := url.Values{"csrf_token": {"test-csrf"}}
	post := httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+strconvUint(uint64(session.ID))+"/revoke", strings.NewReader(form.Encode())).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	post.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test-csrf"})
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, post)
	var saved model.UserSession
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != `"cache", "storage"` || response.Header().Get("Location") != "/server/auth/login" || db.First(&saved, session.ID).Error != nil || saved.RevokedAt == nil {
		t.Fatalf("current-session revoke status=%d headers=%v", response.Code, response.Header())
	}
	activeToken := testutil.Credential(t, "")
	active := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(activeToken), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&active).Error; err != nil {
		t.Fatal(err)
	}
	other := model.UserSession{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), IPAddress: "203.0.113.7", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	otherRequest := httptest.NewRequest(http.MethodPost, "/users/security/sessions/"+strconvUint(uint64(other.ID))+"/revoke", strings.NewReader(form.Encode())).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	otherRequest.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: activeToken})
	otherRequest.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test-csrf"})
	otherRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	otherResponse := httptest.NewRecorder()
	router.ServeHTTP(otherResponse, otherRequest)
	if otherResponse.Code != http.StatusSeeOther || otherResponse.Header().Get("Location") != "/users/security/sessions?notice=revoked" {
		t.Fatalf("other-session revoke status=%d location=%q", otherResponse.Code, otherResponse.Header().Get("Location"))
	}
	saved = model.UserSession{}
	if err := db.First(&saved, other.ID).Error; err != nil || saved.RevokedAt == nil {
		t.Fatalf("other session was not revoked: %v", err)
	}
	noticeRequest := httptest.NewRequest(http.MethodGet, "/users/security/sessions?notice=revoked", nil).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, &user))
	noticeRequest.AddCookie(&http.Cookie{Name: middleware.UserSessionCookie, Value: activeToken})
	notice := httptest.NewRecorder()
	router.ServeHTTP(notice, noticeRequest)
	if notice.Code != http.StatusOK || !strings.Contains(notice.Body.String(), `role="status"`) {
		t.Fatalf("post-redirect notice status=%d", notice.Code)
	}
}

func strconvUint(value uint64) string {
	return strconv.FormatUint(value, 10)
}
