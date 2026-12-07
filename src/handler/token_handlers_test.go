package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestTokenHandlersCreateListRotateAndRevoke(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:token-handler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Token{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "token-owner", Email: "owner@example.test", Role: model.RoleUser, IsActive: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	cfg := &config.Config{}

	create := httptest.NewRecorder()
	CreateToken(cfg, db).ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/tokens", strings.NewReader(`{"name":"read-only","scopes":["registry:read"]}`)).WithContext(ctx))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	var response struct {
		Data createdToken `json:"data"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &response); err != nil || !strings.HasPrefix(response.Data.Token, "usr_") {
		t.Fatalf("create response missing user token: %v", err)
	}
	var stored model.Token
	if err := db.First(&stored, response.Data.ID).Error; err != nil || stored.TokenHash != model.HashToken(response.Data.Token) {
		t.Fatalf("stored token hash mismatch: %v", err)
	}

	list := httptest.NewRecorder()
	ListTokens(db).ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/tokens", nil).WithContext(ctx))
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), response.Data.Token) || strings.Contains(list.Body.String(), stored.TokenHash) {
		t.Fatalf("token list exposed secret material: status=%d body=%s", list.Code, list.Body.String())
	}
	var listed struct {
		Data []tokenMetadata `json:"data"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil || len(listed.Data) != 1 || listed.Data[0].Prefix != response.Data.Prefix {
		t.Fatalf("token list metadata mismatch: data=%+v err=%v", listed.Data, err)
	}

	router := chi.NewRouter()
	router.Get("/tokens/{token_id}", GetToken(db))
	router.Post("/tokens/{token_id}/rotate", RotateToken(cfg, db))
	router.Delete("/tokens/{token_id}", DeleteToken(db))
	detail := httptest.NewRecorder()
	router.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/tokens/"+jsonNumber(response.Data.ID), nil).WithContext(ctx))
	if detail.Code != http.StatusOK || strings.Contains(detail.Body.String(), response.Data.Token) || strings.Contains(detail.Body.String(), stored.TokenHash) {
		t.Fatalf("token details leaked secret material: status=%d body=%s", detail.Code, detail.Body.String())
	}
	rotate := httptest.NewRecorder()
	router.ServeHTTP(rotate, httptest.NewRequest(http.MethodPost, "/tokens/"+jsonNumber(response.Data.ID)+"/rotate", nil).WithContext(ctx))
	if rotate.Code != http.StatusOK {
		t.Fatalf("rotate status=%d body=%s", rotate.Code, rotate.Body.String())
	}
	var rotated struct {
		Data createdToken `json:"data"`
	}
	if err := json.Unmarshal(rotate.Body.Bytes(), &rotated); err != nil || rotated.Data.Token == response.Data.Token {
		t.Fatalf("rotation did not replace token: %v", err)
	}

	delete := httptest.NewRecorder()
	router.ServeHTTP(delete, httptest.NewRequest(http.MethodDelete, "/tokens/"+jsonNumber(response.Data.ID), nil).WithContext(ctx))
	if delete.Code != http.StatusNoContent {
		t.Fatalf("delete status=%d body=%s", delete.Code, delete.Body.String())
	}
	if err := db.First(&stored, response.Data.ID).Error; err != nil || stored.IsActive || stored.RevokedAt == nil {
		t.Fatalf("token was not revoked: %v", err)
	}
}

func TestUserRoleAdminStillGetsUserTokenPrefix(t *testing.T) {
	token, err := model.GenerateUserToken()
	if err != nil || !strings.HasPrefix(token, "usr_") {
		t.Fatalf("user token prefix=%q err=%v", token, err)
	}
}

func jsonNumber(value uint) string {
	return strconv.FormatUint(uint64(value), 10)
}
