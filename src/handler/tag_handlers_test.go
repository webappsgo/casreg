package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestTagHandlersReadScanAndProtectDeletion(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:tag-handler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Registry{}, &model.Repository{}, &model.Manifest{}, &model.Tag{}, &model.ScanResult{}, &model.Vulnerability{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "tag-owner", Email: "tag-owner@example.test", Role: model.RoleUser}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "public", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: owner.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{RegistryID: registry.ID, Name: "alpine", Visibility: "inherit", EnableScanning: true}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	manifest := model.Manifest{RepositoryID: repository.ID, Digest: "sha256:abc", SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json"}
	if err := db.Create(&manifest).Error; err != nil {
		t.Fatal(err)
	}
	tag := model.Tag{RepositoryID: repository.ID, Name: "latest", ManifestID: manifest.ID, IsProtected: true}
	if err := db.Create(&tag).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	router := chi.NewRouter()
	router.Get("/registries/{registry}/repositories/{repo}/tags", ListTags(db))
	router.Get("/registries/{registry}/repositories/{repo}/tags/{tag}", GetTag(db))
	router.Delete("/registries/{registry}/repositories/{repo}/tags/{tag}", DeleteTag(db, nil))
	router.Post("/registries/{registry}/repositories/{repo}/tags/{tag}/scan", ScanTag(&config.Config{Features: config.FeaturesConfig{ScanningEnabled: true}}, db, nil))
	router.Get("/registries/{registry}/repositories/{repository}/tags/{tag}/scans", GetScanResults(db))
	scanRequest := httptest.NewRecorder()
	router.ServeHTTP(scanRequest, httptest.NewRequest(http.MethodPost, "/registries/public/repositories/alpine/tags/latest/scan", nil).WithContext(ctx))
	if scanRequest.Code != http.StatusAccepted || !strings.Contains(scanRequest.Body.String(), `"status": "pending"`) {
		t.Fatalf("scan queue status=%d body=%s", scanRequest.Code, scanRequest.Body.String())
	}
	var scan model.ScanResult
	if err := db.Where("tag_id = ?", tag.ID).First(&scan).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&scan).Update("status", model.ScanStatusCompleted).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Vulnerability{ScanResultID: scan.ID, VulnerabilityID: "CVE-2026-0001", PackageName: "busybox", InstalledVersion: "1.0", Severity: model.SeverityHigh}).Error; err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/registries/public/repositories/alpine/tags", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "latest") {
		t.Fatalf("tag list status=%d body=%s", list.Code, list.Body.String())
	}
	scanResponse := httptest.NewRecorder()
	router.ServeHTTP(scanResponse, httptest.NewRequest(http.MethodGet, "/registries/public/repositories/alpine/tags/latest/scans", nil))
	if scanResponse.Code != http.StatusOK || !strings.Contains(scanResponse.Body.String(), "CVE-2026-0001") {
		t.Fatalf("scan result status=%d body=%s", scanResponse.Code, scanResponse.Body.String())
	}
	protected := httptest.NewRecorder()
	router.ServeHTTP(protected, httptest.NewRequest(http.MethodDelete, "/registries/public/repositories/alpine/tags/latest", nil).WithContext(ctx))
	if protected.Code != http.StatusConflict {
		t.Fatalf("protected tag delete status=%d body=%s", protected.Code, protected.Body.String())
	}

	if err := db.Model(&tag).Update("is_protected", false).Error; err != nil {
		t.Fatal(err)
	}
	removed := httptest.NewRecorder()
	router.ServeHTTP(removed, httptest.NewRequest(http.MethodDelete, "/registries/public/repositories/alpine/tags/latest", nil).WithContext(ctx))
	if removed.Code != http.StatusOK {
		t.Fatalf("tag delete status=%d body=%s", removed.Code, removed.Body.String())
	}
}
