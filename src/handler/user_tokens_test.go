package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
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
)

func TestUserTokensPageCreatesAndRevokesOnlyOwnedTokens(t *testing.T) {
	db := identityTestDB(t)
	user := model.User{Username: "token-page", Email: "token-page@example.test", Role: model.RoleAdmin, IsActive: true, Status: "active", Timezone: "Asia/Tokyo"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Security: config.SecurityConfig{CSRFSecret: "test-csrf-secret"}}
	page := middleware.Security(cfg)(UserTokensPage(cfg, db, server.Assets))
	router := chi.NewRouter()
	router.Handle("/users/tokens", page)
	router.Handle("/users/tokens/{token_id}/{action}", page)
	bootstrap := httptest.NewRecorder()
	router.ServeHTTP(bootstrap, httptest.NewRequest(http.MethodGet, "/users/tokens", nil).WithContext(ctx))
	csrfCookie := bootstrap.Result().Cookies()[0]
	csrfToken := csrfCookie.Value
	values := url.Values{"name": {"automation"}, "scopes": {model.ScopeRead}}
	values.Set("csrf_token", csrfToken)
	create := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(values.Encode())).WithContext(ctx)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	router.ServeHTTP(create, request)
	if create.Code != http.StatusOK || create.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(create.Body.String(), "Copy your new API token") ||
		!strings.Contains(create.Body.String(), "Token ID") ||
		!strings.Contains(create.Body.String(), `<html lang="en" dir="ltr" class="theme-dark" data-theme="dark">`) ||
		!strings.Contains(create.Body.String(), `id="navigation"`) ||
		!strings.Contains(create.Body.String(), `class="site-footer"`) ||
		!strings.Contains(create.Body.String(), `name="csrf_token"`) ||
		strings.Contains(create.Body.String(), `name="scopes" multiple`) ||
		!strings.Contains(create.Body.String(), `name="scopes" required`) {
		t.Fatalf("token create response status=%d headers=%v body=%s", create.Code, create.Header(), create.Body.String())
	}
	csrfFormToken := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(create.Body.String())
	if len(csrfFormToken) != 2 || csrfFormToken[1] != csrfToken {
		t.Fatalf("token create response did not retain a usable CSRF token: body=%s", create.Body.String())
	}
	var token model.Token
	if err := db.Where("user_id = ? AND name = ?", user.ID, "automation").First(&token).Error; err != nil || token.Prefix == "" || !strings.Contains(create.Body.String(), token.Prefix) {
		t.Fatalf("created token metadata missing: token=%+v err=%v", token, err)
	}
	if expected := i18n.FormatTimeForRequest(token.CreatedAt, "en", user.Timezone, false); !strings.Contains(create.Body.String(), expected) {
		t.Fatalf("token creation time did not use account timezone %q: body=%s", expected, create.Body.String())
	}
	revealed := regexp.MustCompile(`value="(usr_[A-Za-z0-9]{32})"`).FindStringSubmatch(create.Body.String())
	if len(revealed) != 2 {
		t.Fatal("created token was not revealed exactly once with a user token prefix")
	}
	get := httptest.NewRecorder()
	getRequest := httptest.NewRequest(http.MethodGet, "/users/tokens", nil).WithContext(ctx)
	getRequest.AddCookie(csrfCookie)
	router.ServeHTTP(get, getRequest)
	if get.Code != http.StatusOK || strings.Contains(get.Body.String(), token.TokenHash) || strings.Contains(get.Body.String(), revealed[1]) || strings.Contains(get.Body.String(), "Copy your new API token") {
		t.Fatalf("token page GET exposed a secret: status=%d", get.Code)
	}

	rotate := httptest.NewRecorder()
	rotateValues := url.Values{"csrf_token": {csrfToken}}
	rotateRequest := httptest.NewRequest(http.MethodPost, "/users/tokens/"+strconvTokenID(token.ID)+"/rotate", strings.NewReader(rotateValues.Encode())).WithContext(ctx)
	rotateRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotateRequest.AddCookie(csrfCookie)
	router.ServeHTTP(rotate, rotateRequest)
	rotated := regexp.MustCompile(`value="(usr_[A-Za-z0-9]{32})"`).FindStringSubmatch(rotate.Body.String())
	if rotate.Code != http.StatusOK || rotate.Header().Get("Cache-Control") != "no-store" || len(rotated) != 2 || rotated[1] == revealed[1] || !strings.Contains(rotate.Body.String(), "Confirm rotation") {
		t.Fatalf("token rotation status=%d headers=%v body=%s", rotate.Code, rotate.Header(), rotate.Body.String())
	}
	if err := db.First(&token, token.ID).Error; err != nil || !token.IsActive || token.TokenHash == model.HashToken(revealed[1]) {
		t.Fatalf("rotated token did not replace the prior credential: token=%+v err=%v", token, err)
	}
	expiredSecret, err := model.GenerateUserToken()
	if err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().UTC().Add(-time.Hour)
	expiredToken := model.Token{UserID: user.ID, Name: "expired automation", TokenHash: model.HashToken(expiredSecret), Prefix: expiredSecret[:8], ExpiresAt: &expiredAt, IsActive: true}
	expiredToken.SetScopes([]string{model.ScopeRead})
	if err := db.Create(&expiredToken).Error; err != nil {
		t.Fatal(err)
	}
	getAfterRotation := httptest.NewRecorder()
	getAfterRotationRequest := httptest.NewRequest(http.MethodGet, "/users/tokens", nil).WithContext(ctx)
	getAfterRotationRequest.AddCookie(csrfCookie)
	router.ServeHTTP(getAfterRotation, getAfterRotationRequest)
	if strings.Contains(getAfterRotation.Body.String(), rotated[1]) || strings.Contains(getAfterRotation.Body.String(), revealed[1]) ||
		!strings.Contains(getAfterRotation.Body.String(), `action="/users/tokens/`+strconvTokenID(expiredToken.ID)+`/delete"`) ||
		strings.Contains(getAfterRotation.Body.String(), `action="/users/tokens/`+strconvTokenID(expiredToken.ID)+`/rotate"`) {
		t.Fatalf("token page GET exposed a created or rotated secret: body=%s", getAfterRotation.Body.String())
	}

	arabic := httptest.NewRecorder()
	arabicRequest := httptest.NewRequest(http.MethodGet, "/users/tokens?lang=ar", nil).WithContext(ctx)
	arabicRequest.AddCookie(csrfCookie)
	router.ServeHTTP(arabic, arabicRequest)
	if arabic.Code != http.StatusOK || !strings.Contains(arabic.Body.String(), `<html lang="ar" dir="rtl"`) || !strings.Contains(arabic.Body.String(), "رموز API") {
		t.Fatalf("Arabic token page did not render translated RTL shell: status=%d body=%s", arabic.Code, arabic.Body.String())
	}

	revoke := httptest.NewRecorder()
	revokeValues := url.Values{"csrf_token": {csrfToken}}
	revokeRequest := httptest.NewRequest(http.MethodPost, "/users/tokens/"+strconvTokenID(token.ID)+"/delete", strings.NewReader(revokeValues.Encode())).WithContext(ctx)
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeRequest.AddCookie(csrfCookie)
	router.ServeHTTP(revoke, revokeRequest)
	if revoke.Code != http.StatusSeeOther || revoke.Header().Get("Location") != "/users/tokens?notice=revoked" {
		t.Fatalf("token revoke status=%d location=%q", revoke.Code, revoke.Header().Get("Location"))
	}
	if err := db.First(&token, token.ID).Error; err != nil || token.IsActive || token.RevokedAt == nil {
		t.Fatalf("token was not revoked: token=%+v err=%v", token, err)
	}
}

func strconvTokenID(id uint) string {
	return strconv.FormatUint(uint64(id), 10)
}
