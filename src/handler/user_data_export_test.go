package handler

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func userDataExportTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.PrivacyDataRequest{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func TestDownloadUserDataExportRequiresReadyUnexpiredOwnedRequest(t *testing.T) {
	db := userDataExportTestDB(t)
	owner := model.User{Username: "export-owner", Email: "owner@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	other := model.User{Username: "export-other", Email: "other@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	cfg := &config.Config{}
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key)
	readyExpiry := time.Now().UTC().Add(time.Hour)
	root := t.TempDir()

	makeRequest := func(userID uint, status string, expiry *time.Time, payload string) model.PrivacyDataRequest {
		t.Helper()
		request := model.PrivacyDataRequest{ID: uuid.NewString(), UserID: userID, SubjectID: uuid.NewString(), Kind: model.PrivacyRequestExport, Status: status, CreatedAt: time.Now().UTC()}
		path, size, err := model.WriteEncryptedPrivacyExport(root, request.ID, key, map[string]string{"format": "1", "payload": payload})
		if err != nil {
			t.Fatalf("write encrypted export: %v", err)
		}
		request.ExportPath = path
		request.ExportSize = size
		readyAt := expiry.Add(-7 * 24 * time.Hour)
		request.CompletedAt = &readyAt
		if err := db.Save(&request).Error; err != nil {
			t.Fatal(err)
		}
		return request
	}
	ready := makeRequest(owner.ID, model.PrivacyRequestReady, &readyExpiry, "owner-data")
	queued := makeRequest(owner.ID, model.PrivacyRequestQueued, &readyExpiry, "queued-secret")
	expiredAt := time.Now().UTC().Add(-time.Second)
	expired := makeRequest(owner.ID, model.PrivacyRequestReady, &expiredAt, "expired-secret")
	otherReady := makeRequest(other.ID, model.PrivacyRequestReady, &readyExpiry, "other-account-secret")

	call := func(user *model.User, id string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/users/data/export/"+id, nil)
		request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, user))
		router := chi.NewRouter()
		router.Get("/users/data/export/{id}", DownloadUserDataExport(cfg, db))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	response := call(&owner, ready.ID)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Cache-Control") != "private, no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(response.Header().Get("Content-Disposition"), ready.ID) || !strings.Contains(response.Body.String(), "owner-data") {
		t.Fatalf("ready download status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	for _, id := range []string{queued.ID, expired.ID, otherReady.ID, "not-a-request"} {
		response := call(&owner, id)
		if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "other-account-secret") || strings.Contains(response.Body.String(), "queued-secret") {
			t.Errorf("unavailable download id=%q status=%d body=%s; want non-disclosing 404", id, response.Code, response.Body.String())
		}
	}
	response = call(nil, ready.ID)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "/server/auth/login") {
		t.Errorf("anonymous download status=%d location=%q; want login redirect", response.Code, response.Header().Get("Location"))
	}
}

func TestDownloadUserDataExportDoesNotExposeInvalidCiphertext(t *testing.T) {
	db := userDataExportTestDB(t)
	user := model.User{Username: "export-corrupt", Email: "corrupt@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	readyAt := expires.Add(-7 * 24 * time.Hour)
	request := model.PrivacyDataRequest{ID: uuid.NewString(), UserID: user.ID, SubjectID: uuid.NewString(), Kind: model.PrivacyRequestExport, Status: model.PrivacyRequestReady, CreatedAt: time.Now().UTC(), CompletedAt: &readyAt, ExportPath: t.TempDir() + "/placeholder.enc"}
	request.ExportPath = strings.TrimSuffix(request.ExportPath, "placeholder.enc") + request.ID + ".enc"
	if err := db.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	call := httptest.NewRequest(http.MethodGet, "/users/data/export/"+request.ID, nil)
	call = call.WithContext(context.WithValue(call.Context(), middleware.UserContextKey, &user))
	router := chi.NewRouter()
	router.Get("/users/data/export/{id}", DownloadUserDataExport(cfg, db))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, call)
	if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "cipher") || strings.Contains(response.Body.String(), request.ExportPath) {
		t.Fatalf("corrupt download status=%d body=%s", response.Code, response.Body.String())
	}
}
