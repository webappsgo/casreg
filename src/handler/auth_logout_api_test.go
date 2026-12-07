package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestAuthLogoutAPIRevokesOnlyCurrentBearerToken(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:auth-logout-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Token{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "logout-user", Email: "logout@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	credential := testutil.Credential(t, "usr_")
	token := model.Token{UserID: user.ID, Name: "logout test", TokenHash: model.HashToken(credential), IsActive: true}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1"}}
	router := chi.NewRouter()
	router.Post("/api/v1/server/auth/logout", AuthLogoutAPI(db))
	protected := middleware.Authenticate(cfg, db)(router)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/logout", nil)
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	protected.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", response.Code, response.Body.String())
	}
	var stored model.Token
	if err := db.First(&stored, token.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.IsActive || stored.RevokedAt == nil {
		t.Fatalf("token was not revoked: %+v", stored)
	}
}
