package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

func ociTestServer(t *testing.T) (*gorm.DB, storage.Storage, *model.User, *chi.Mux) {
	t.Helper()
	databaseName := "file:" + strings.ReplaceAll(t.Name(), "/", "-") + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(databaseName), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Registry{}, &model.Repository{}, &model.Tag{}, &model.Manifest{}, &model.Blob{}, &model.BlobUpload{}, &model.Layer{}, &model.PullStat{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "oci-owner", Email: "oci-owner@example.test", Role: model.RoleUser}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "library", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: owner.ID}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{RegistryID: registry.ID, Name: "alpine", Visibility: "inherit", EnableScanning: true}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	store, err := storage.NewLocalStorage(&config.Config{Storage: config.StorageConfig{Path: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/v2/{registry}/{repository}/manifests/{reference}", GetManifest(db, store))
	router.Put("/v2/{registry}/{repository}/manifests/{reference}", PutManifest(db, store))
	router.Delete("/v2/{registry}/{repository}/manifests/{reference}", DeleteManifest(db, store))
	router.Get("/v2/{registry}/{repository}/blobs/{digest}", GetBlob(db, store))
	router.Delete("/v2/{registry}/{repository}/blobs/{digest}", DeleteBlob(db, store))
	router.Post("/v2/{registry}/{repository}/blobs/uploads/", StartBlobUpload(db, store))
	router.Get("/v2/{registry}/{repository}/blobs/uploads/{uuid}", GetBlobUploadStatus(db, store))
	router.Patch("/v2/{registry}/{repository}/blobs/uploads/{uuid}", UploadBlobChunk(db, store))
	router.Put("/v2/{registry}/{repository}/blobs/uploads/{uuid}", CompleteBlobUpload(db, store))
	router.Delete("/v2/{registry}/{repository}/blobs/uploads/{uuid}", CancelBlobUpload(db, store))
	router.Get("/v2/{registry}/{repository}/tags/list", ListTagsV2(db))
	return db, store, &owner, router
}

func TestOCIManifestPushPullAndDelete(t *testing.T) {
	db, store, owner, router := ociTestServer(t)
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, owner)
	if _, err := store.Put("library", "alpine", strings.NewReader("config"), 6); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestBytes([]byte("config")), "size": 6},
		"layers":        []any{},
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	push := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/v2/library/alpine/manifests/latest", strings.NewReader(string(body))).WithContext(ownerContext)
	request.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	router.ServeHTTP(push, request)
	if push.Code != http.StatusCreated {
		t.Fatalf("manifest push status=%d body=%s", push.Code, push.Body.String())
	}
	digest := digestBytes(body)
	if got := push.Header().Get("Docker-Content-Digest"); got != digest {
		t.Fatalf("manifest digest=%q want=%q", got, digest)
	}

	pull := httptest.NewRecorder()
	router.ServeHTTP(pull, httptest.NewRequest(http.MethodGet, "/v2/library/alpine/manifests/latest", nil))
	if pull.Code != http.StatusOK || pull.Body.String() != string(body) {
		t.Fatalf("manifest pull status=%d body=%s", pull.Code, pull.Body.String())
	}
	listing := httptest.NewRecorder()
	router.ServeHTTP(listing, httptest.NewRequest(http.MethodGet, "/v2/library/alpine/tags/list", nil))
	if listing.Code != http.StatusOK || !strings.Contains(listing.Body.String(), "latest") {
		t.Fatalf("tag listing status=%d body=%s", listing.Code, listing.Body.String())
	}

	removeTag := httptest.NewRecorder()
	router.ServeHTTP(removeTag, httptest.NewRequest(http.MethodDelete, "/v2/library/alpine/manifests/latest", nil).WithContext(ownerContext))
	if removeTag.Code != http.StatusAccepted {
		t.Fatalf("tag delete status=%d body=%s", removeTag.Code, removeTag.Body.String())
	}
	removeManifest := httptest.NewRecorder()
	router.ServeHTTP(removeManifest, httptest.NewRequest(http.MethodDelete, "/v2/library/alpine/manifests/"+digest, nil).WithContext(ownerContext))
	if removeManifest.Code != http.StatusAccepted {
		t.Fatalf("manifest delete status=%d body=%s", removeManifest.Code, removeManifest.Body.String())
	}
	var remaining int64
	if err := db.Model(&model.Manifest{}).Count(&remaining).Error; err != nil || remaining != 0 {
		t.Fatalf("remaining manifests=%d err=%v", remaining, err)
	}
	var blob model.Blob
	if err := db.Where("digest = ?", digestBytes([]byte("config"))).First(&blob).Error; err != nil || blob.RefCount != 0 {
		t.Fatalf("blob refcount=%d err=%v", blob.RefCount, err)
	}
}

type failingDeleteStorage struct {
	storage.Storage
	err error
}

func (s failingDeleteStorage) Delete(string, string, string) error { return s.err }

func TestOCIDeleteManifestPreservesDatabaseStateWhenStorageFails(t *testing.T) {
	db, store, owner, _ := ociTestServer(t)
	configData := []byte("config data")
	configDigest := digestBytes(configData)
	if _, err := store.Put("library", "alpine", strings.NewReader(string(configData)), int64(len(configData))); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"` + configDigest + `","size":11},"layers":[]}`)
	manifestDigest := digestBytes(body)
	if _, err := store.Put("library", "alpine", strings.NewReader(string(body)), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	var registry model.Registry
	if err := db.Where("name = ?", "library").First(&registry).Error; err != nil {
		t.Fatal(err)
	}
	var repository model.Repository
	if err := db.Where("registry_id = ? AND name = ?", registry.ID, "alpine").First(&repository).Error; err != nil {
		t.Fatal(err)
	}
	manifest := model.Manifest{RepositoryID: repository.ID, Digest: manifestDigest, SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json", ManifestData: body}
	if err := db.Create(&manifest).Error; err != nil {
		t.Fatal(err)
	}
	blob := model.Blob{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: configDigest, MediaType: "application/octet-stream", Size: int64(len(configData)), StoragePath: configDigest, RefCount: 1}
	if err := db.Create(&blob).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Delete("/v2/{registry}/{repository}/manifests/{reference}", DeleteManifest(db, failingDeleteStorage{Storage: store, err: errors.New("storage unavailable")}))
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, owner)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/v2/library/alpine/manifests/"+manifestDigest, nil).WithContext(ctx))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("manifest deletion status=%d body=%s", response.Code, response.Body.String())
	}
	var saved model.Manifest
	if err := db.Where("repository_id = ? AND digest = ?", repository.ID, manifestDigest).First(&saved).Error; err != nil {
		t.Fatalf("manifest metadata was removed after storage failure: %v", err)
	}
	var savedBlob model.Blob
	if err := db.Where("id = ?", blob.ID).First(&savedBlob).Error; err != nil || savedBlob.RefCount != 1 {
		t.Fatalf("blob reference count changed after storage failure: refs=%d err=%v", savedBlob.RefCount, err)
	}
}

func TestOCIBlobUploadValidatesDigestAndStreamsStoredBytes(t *testing.T) {
	_, _, owner, router := ociTestServer(t)
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, owner)
	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodPost, "/v2/library/alpine/blobs/uploads/", nil).WithContext(ownerContext))
	if start.Code != http.StatusAccepted {
		t.Fatalf("upload start status=%d body=%s", start.Code, start.Body.String())
	}
	uploadID := start.Header().Get("Docker-Upload-UUID")
	if uploadID == "" {
		t.Fatal("upload start did not return an upload ID")
	}
	path := "/v2/library/alpine/blobs/uploads/" + uploadID
	chunk := []byte("layer bytes")
	appendChunk := httptest.NewRecorder()
	router.ServeHTTP(appendChunk, httptest.NewRequest(http.MethodPatch, path, strings.NewReader(string(chunk))).WithContext(ownerContext))
	if appendChunk.Code != http.StatusAccepted {
		t.Fatalf("upload chunk status=%d body=%s", appendChunk.Code, appendChunk.Body.String())
	}
	status := httptest.NewRecorder()
	router.ServeHTTP(status, httptest.NewRequest(http.MethodGet, path, nil).WithContext(ownerContext))
	if status.Code != http.StatusNoContent || status.Header().Get("Range") != "0-10" {
		t.Fatalf("upload status=%d range=%q", status.Code, status.Header().Get("Range"))
	}
	digest := digestBytes(chunk)
	complete := httptest.NewRecorder()
	router.ServeHTTP(complete, httptest.NewRequest(http.MethodPut, path+"?digest="+digest, nil).WithContext(ownerContext))
	if complete.Code != http.StatusCreated || complete.Header().Get("Docker-Content-Digest") != digest {
		t.Fatalf("upload complete status=%d body=%s", complete.Code, complete.Body.String())
	}

	pull := httptest.NewRecorder()
	router.ServeHTTP(pull, httptest.NewRequest(http.MethodGet, "/v2/library/alpine/blobs/"+digest, nil))
	if pull.Code != http.StatusOK || pull.Body.String() != string(chunk) {
		t.Fatalf("blob pull status=%d body=%s", pull.Code, pull.Body.String())
	}
	remove := httptest.NewRecorder()
	router.ServeHTTP(remove, httptest.NewRequest(http.MethodDelete, "/v2/library/alpine/blobs/"+digest, nil).WithContext(ownerContext))
	if remove.Code != http.StatusAccepted {
		t.Fatalf("blob delete status=%d body=%s", remove.Code, remove.Body.String())
	}
}

func TestOCIRejectsUnauthenticatedWritesAndInvalidDigests(t *testing.T) {
	_, _, _, router := ociTestServer(t)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPut, "/v2/library/alpine/manifests/latest", strings.NewReader(`{}`)))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated write status=%d", response.Code)
	}
	invalid := httptest.NewRecorder()
	router.ServeHTTP(invalid, httptest.NewRequest(http.MethodGet, "/v2/library/alpine/blobs/not-a-digest", nil))
	if invalid.Code != http.StatusNotFound || !strings.Contains(invalid.Body.String(), "BLOB_UNKNOWN") {
		t.Fatalf("invalid digest response status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}
