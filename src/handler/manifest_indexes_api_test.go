package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

func manifestIndexTestSetup(t *testing.T) (*gorm.DB, storage.Storage, *model.User, model.Registry, model.Repository) {
	t.Helper()
	db, store, owner, _ := ociTestServer(t)
	var registry model.Registry
	if err := db.Where("owner_id = ?", owner.ID).First(&registry).Error; err != nil {
		t.Fatal(err)
	}
	var repository model.Repository
	if err := db.Where("registry_id = ?", registry.ID).First(&repository).Error; err != nil {
		t.Fatal(err)
	}
	return db, store, owner, registry, repository
}

func createIndexTestManifest(t *testing.T, db *gorm.DB, store storage.Storage, registry model.Registry, repository model.Repository, osName, architecture, variant, marker string) model.Manifest {
	t.Helper()
	configBody, err := json.Marshal(map[string]string{"os": osName, "architecture": architecture, "variant": variant, "created": marker})
	if err != nil {
		t.Fatal(err)
	}
	configDigest := digestBytes(configBody)
	if _, err := store.Put(registry.Name, repository.Name, strings.NewReader(string(configBody)), int64(len(configBody))); err != nil {
		t.Fatal(err)
	}
	manifestBody, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": configDigest, "size": len(configBody)},
		"layers": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := digestBytes(manifestBody)
	if _, err := store.Put(registry.Name, repository.Name, strings.NewReader(string(manifestBody)), int64(len(manifestBody))); err != nil {
		t.Fatal(err)
	}
	manifest := model.Manifest{RepositoryID: repository.ID, Digest: digest, SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json", ConfigDigest: configDigest, ConfigMediaType: "application/vnd.oci.image.config.v1+json", ConfigSize: int64(len(configBody)), ManifestData: manifestBody}
	if err := db.Create(&manifest).Error; err != nil {
		t.Fatal(err)
	}
	return manifest
}

func TestCreateManifestIndexPersistsOCIIndexAndChildReferences(t *testing.T) {
	db, store, owner, registry, repository := manifestIndexTestSetup(t)
	amd64 := createIndexTestManifest(t, db, store, registry, repository, "linux", "amd64", "", "one")
	arm64 := createIndexTestManifest(t, db, store, registry, repository, "linux", "arm64", "v8", "two")
	body := `{"destination_registry":"library","destination_repository":"alpine","manifests":["` + amd64.Digest + `","` + arm64.Digest + `"]}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/images/manifest-indexes", strings.NewReader(body)).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, owner))
	response := httptest.NewRecorder()
	CreateManifestIndex(db, store).ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("index status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Digest    string `json:"digest"`
			MediaType string `json:"media_type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !isSHA256Digest(payload.Data.Digest) || payload.Data.MediaType != ociIndexMediaType {
		t.Fatalf("index response=%+v", payload.Data)
	}
	var index model.Manifest
	if err := db.Where("repository_id = ? AND digest = ?", repository.ID, payload.Data.Digest).First(&index).Error; err != nil {
		t.Fatal(err)
	}
	var content struct {
		SchemaVersion int                       `json:"schemaVersion"`
		MediaType     string                    `json:"mediaType"`
		Manifests     []manifestIndexDescriptor `json:"manifests"`
	}
	if err := json.Unmarshal(index.ManifestData, &content); err != nil {
		t.Fatal(err)
	}
	if content.SchemaVersion != 2 || content.MediaType != ociIndexMediaType || len(content.Manifests) != 2 || content.Manifests[1].Platform.Variant != "v8" {
		t.Fatalf("persisted index=%+v", content)
	}
	for _, child := range []model.Manifest{amd64, arm64} {
		var blob model.Blob
		if err := db.Where("registry_id = ? AND repository_id = ? AND digest = ?", registry.ID, repository.ID, child.Digest).First(&blob).Error; err != nil || blob.RefCount != 1 {
			t.Fatalf("child reference=%+v err=%v", blob, err)
		}
	}
}

func TestCreateManifestIndexRejectsDuplicatePlatformsAndCrossRepositoryReferences(t *testing.T) {
	db, store, owner, registry, repository := manifestIndexTestSetup(t)
	first := createIndexTestManifest(t, db, store, registry, repository, "linux", "amd64", "", "one")
	second := createIndexTestManifest(t, db, store, registry, repository, "linux", "amd64", "", "two")
	call := func(digests string) *httptest.ResponseRecorder {
		body := `{"destination_registry":"library","destination_repository":"alpine","manifests":[` + digests + `]}`
		request := httptest.NewRequest(http.MethodPost, "/api/v1/images/manifest-indexes", strings.NewReader(body)).WithContext(context.WithValue(context.Background(), middleware.UserContextKey, owner))
		response := httptest.NewRecorder()
		CreateManifestIndex(db, store).ServeHTTP(response, request)
		return response
	}
	duplicate := call(`"` + first.Digest + `","` + second.Digest + `"`)
	if duplicate.Code != http.StatusBadRequest || !strings.Contains(duplicate.Body.String(), "DUPLICATE_PLATFORM") {
		t.Fatalf("duplicate platform status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
	other := model.Repository{RegistryID: registry.ID, Name: "other/image"}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	foreign := createIndexTestManifest(t, db, store, registry, other, "linux", "arm64", "", "three")
	crossRepository := call(`"` + first.Digest + `","` + foreign.Digest + `"`)
	if crossRepository.Code != http.StatusNotFound || !strings.Contains(crossRepository.Body.String(), "MANIFEST_NOT_FOUND") {
		t.Fatalf("cross repository status=%d body=%s", crossRepository.Code, crossRepository.Body.String())
	}
}
