package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func privacyRequestTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.PrivacyDataRequest{}, &model.PrivacySubject{}, &model.ReauthProof{}, &model.PasskeyReauthProof{}, &model.UserConsent{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func TestUserPrivacyAndConsentPagesRenderAuthenticatedState(t *testing.T) {
	db := privacyRequestTestDB(t)
	user := model.User{Username: "page-owner", Email: "page-owner@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	request, _, created, err := model.CreatePrivacyDataRequest(db, user.ID, model.PrivacyRequestExport, time.Now().UTC())
	if err != nil || !created {
		t.Fatalf("create privacy export request: created=%t error=%v", created, err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &user)
	privacy := httptest.NewRecorder()
	UserPrivacyDataPage(&config.Config{}, db, server.Assets).ServeHTTP(privacy, httptest.NewRequest(http.MethodGet, "/users/data/export", nil).WithContext(ctx))
	if privacy.Code != http.StatusOK || privacy.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(privacy.Body.String(), request.ID) {
		t.Fatalf("privacy page status=%d headers=%v body=%s", privacy.Code, privacy.Header(), privacy.Body.String())
	}
	requestRouter := chi.NewRouter()
	requestRouter.Get("/users/data/requests/{request_id}", UserPrivacyRequestPage(&config.Config{}, db, server.Assets))
	requestStatus := httptest.NewRecorder()
	requestRouter.ServeHTTP(requestStatus, httptest.NewRequest(http.MethodGet, "/users/data/requests/"+request.ID, nil).WithContext(ctx))
	if requestStatus.Code != http.StatusOK || requestStatus.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(requestStatus.Body.String(), request.ID) {
		t.Fatalf("request status page status=%d headers=%v body=%s", requestStatus.Code, requestStatus.Header(), requestStatus.Body.String())
	}
	consent := httptest.NewRecorder()
	UserConsentsPage(&config.Config{}, db, server.Assets).ServeHTTP(consent, httptest.NewRequest(http.MethodGet, "/users/consents", nil).WithContext(ctx))
	if consent.Code != http.StatusOK || consent.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(consent.Body.String(), "Consent history") {
		t.Fatalf("consent page status=%d headers=%v body=%s", consent.Code, consent.Header(), consent.Body.String())
	}

	statusRouter := chi.NewRouter()
	statusRouter.Get("/users/data/requests/{request_id}/status", DeletionStatusCapabilityPage(&config.Config{}, db, server.Assets))
	status := httptest.NewRecorder()
	statusRouter.ServeHTTP(status, httptest.NewRequest(http.MethodGet, "/users/data/requests/request-capability/status", nil))
	if status.Code != http.StatusOK || status.Header().Get("Cache-Control") != "no-store" || !strings.Contains(status.Body.String(), "request-capability") {
		t.Fatalf("deletion status capability page status=%d headers=%v body=%s", status.Code, status.Header(), status.Body.String())
	}
}

func TestUserConsentAPIAppendsAccountScopedHistoryAndImportsCookie(t *testing.T) {
	db := privacyRequestTestDB(t)
	user := model.User{Username: "consent-owner", Email: "consent@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	call := func(action, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/consents", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
		response := httptest.NewRecorder()
		UserConsentsAPI(&config.Config{}, db, action).ServeHTTP(response, request)
		return response
	}
	if response := call("patch", `{"consents":{"preferences":true,"analytics":false}}`); response.Code != http.StatusOK {
		t.Fatalf("consent patch status=%d body=%s", response.Code, response.Body.String())
	}
	snapshot := url.PathEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1764700000}`)
	if response := call("import", `{"cookie_consent":"`+snapshot+`"}`); response.Code != http.StatusOK {
		t.Fatalf("consent import status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call("patch", `{"consents":{"essential":true}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("essential consent patch status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call("patch", `{"consents":{"analytics":null}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("null consent value status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call("patch", `{"consents":{"analytics":true,"analytics":false}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("duplicate consent category status=%d body=%s", response.Code, response.Body.String())
	}
	latest, history, err := model.UserConsentHistory(db, user.ID)
	if err != nil || len(history) != 4 || latest["preferences"] || !latest["analytics"] {
		t.Fatalf("latest=%v history=%+v err=%v", latest, history, err)
	}
}

func TestPrivacyExportRequiresAndConsumesFreshSessionProof(t *testing.T) {
	db := privacyRequestTestDB(t)
	user := model.User{Username: "privacy-owner", Email: "privacy@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	call := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/export", nil)
		request.Header.Set("Authorization", "Bearer session-secret")
		request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
		response := httptest.NewRecorder()
		UserPrivacyDataAPI(cfg, db, "request-export").ServeHTTP(response, request)
		return response
	}
	if response := call(); response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "REAUTHENTICATION_REQUIRED") {
		t.Fatalf("missing identity proof status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.PrivacyDataRequest{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("request created without proof: count=%d err=%v", count, err)
	}
	binding := model.HashSessionToken("session-secret")
	if err := model.StorePasskeyReauthProof(db, user.ID, binding, time.Now().UTC().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	response := call()
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status": "queued"`) {
		t.Fatalf("verified export request status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(); response.Code != http.StatusUnauthorized {
		t.Fatalf("identity proof was reusable: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestDeletionRequestRequiresOwnershipTransfer(t *testing.T) {
	db := privacyRequestTestDB(t)
	user := model.User{Username: "org-owner", Email: "org-owner@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	org := model.Organization{Name: "owned-org"}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: org.ID, UserID: user.ID, Role: model.OrgRoleOwner}).Error; err != nil {
		t.Fatal(err)
	}
	binding := model.HashSessionToken("session-secret")
	if err := model.StorePasskeyReauthProof(db, user.ID, binding, time.Now().UTC().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/delete", strings.NewReader(`{"confirm":true}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer session-secret")
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserPrivacyDataAPI(&config.Config{}, db, "request-delete").ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "ORG_OWNERSHIP_TRANSFER_REQUIRED") {
		t.Fatalf("owned organization deletion status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.PrivacyDataRequest{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("deletion request was created before ownership transfer: count=%d err=%v", count, err)
	}
}
