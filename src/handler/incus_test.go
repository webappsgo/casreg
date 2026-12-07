package handler

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/ulikunitz/xz"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

func incusTestArchive(t *testing.T, entryName string) []byte {
	t.Helper()
	var compressed bytes.Buffer
	xzWriter, err := xz.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tarWriter := tar.NewWriter(xzWriter)
	metadata := []byte("architecture: x86_64\nproperties:\n  os: Ubuntu\n  release: 24.04\n  variant: cloud\n  type: container\n")
	if err := tarWriter.WriteHeader(&tar.Header{Name: entryName, Mode: 0o600, Size: int64(len(metadata)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(metadata); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := xzWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestParseIncusMetadataAndRejectsArchiveTraversal(t *testing.T) {
	properties, err := parseIncusMetadata(incusTestArchive(t, "metadata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if properties.OS != "Ubuntu" || properties.Release != "24.04" || properties.Variant != "cloud" || properties.Architecture != "x86_64" || properties.Type != "container" {
		t.Fatalf("metadata properties = %+v", properties)
	}
	if _, err := parseIncusMetadata(incusTestArchive(t, "../metadata.yaml")); err == nil {
		t.Fatal("archive path traversal was accepted")
	}
}

func TestIncusAdminDefaultsToGlobalRegistry(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:incus-global-registry?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = raw.Close() })
	}
	if err := db.AutoMigrate(&model.User{}, &model.Registry{}); err != nil {
		t.Fatal(err)
	}
	admin := model.User{Username: "incus-admin", Email: "incus-admin@example.test", Role: model.RoleAdmin, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	global := model.Registry{Name: "incus", ImageType: model.ImageTypeIncus, IsGlobal: true, IsPublic: true, Visibility: model.VisibilityPublic, OwnerType: "system"}
	if err := db.Create(&global).Error; err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/1.0/images", nil)
	registry, ok := incusWriteRegistry(db, request, &admin)
	if !ok || registry.ID != global.ID {
		t.Fatalf("admin default Incus registry = %+v, %t; want global registry", registry, ok)
	}
}

func newIncusTestRouter(t *testing.T) (*gorm.DB, storage.Storage, *model.User, *chi.Mux) {
	t.Helper()
	databaseName := "file:" + strings.ReplaceAll(t.Name(), "/", "-") + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(databaseName), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Registry{}, &model.IncusImage{}, &model.IncusAlias{}, &model.IncusOperation{}, &model.Quota{}, &model.PullStat{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "incus-owner", Email: "incus-owner@example.test", Role: model.RoleUser, IsActive: true}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	registry := model.Registry{Name: "library", ImageType: model.ImageTypeIncus, Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: owner.ID, QuotaLimit: 1 << 30}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	store, err := storage.NewLocalStorage(&config.Config{Storage: config.StorageConfig{Path: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/1.0", IncusServerInfo("test"))
	router.Get("/1.0/images", IncusImages(db, store))
	router.Post("/1.0/images", IncusImages(db, store))
	router.Get("/1.0/images/{fingerprint}", IncusImages(db, store))
	router.Get("/1.0/images/{fingerprint}/export", IncusImages(db, store))
	router.Post("/1.0/images/{fingerprint}/aliases", IncusImages(db, store))
	router.Get("/1.0/images/{fingerprint}/aliases", IncusImages(db, store))
	router.Delete("/1.0/images/{fingerprint}/aliases", IncusImages(db, store))
	router.Delete("/1.0/images/{fingerprint}", IncusImages(db, store))
	router.Get("/1.0/operations/{uuid}", IncusOperations(db))
	router.Get("/1.0/operations/{uuid}/wait", IncusOperations(db))
	router.Get("/streams/v1/index.json", SimplestreamsIndex(db))
	router.Get("/streams/v1/images.json", SimplestreamsImages(db))
	router.Get("/streams/v1/images/{fingerprint}/{file}", SimplestreamsImageFile(db, store))
	router.Post("/api/v1/images/copies", CopyIncusImage(db))
	return db, store, &owner, router
}

func TestIncusPushListReadExportAndDelete(t *testing.T) {
	db, _, owner, router := newIncusTestRouter(t)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	metadataPart, err := writer.CreateFormFile("metadata", "lxd.tar.xz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metadataPart.Write(incusTestArchive(t, "metadata.yaml")); err != nil {
		t.Fatal(err)
	}
	rootfsPart, err := writer.CreateFormFile("rootfs", "rootfs.tar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootfsPart.Write([]byte("rootfs payload")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, owner)
	request := httptest.NewRequest(http.MethodPost, "/1.0/images?registry=library&alias=ubuntu/24.04/cloud&public=true", &body).WithContext(ownerContext)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	pushed := httptest.NewRecorder()
	router.ServeHTTP(pushed, request)
	if pushed.Code != http.StatusAccepted {
		t.Fatalf("push status=%d body=%s", pushed.Code, pushed.Body.String())
	}
	var envelope struct {
		Metadata map[string]any `json:"metadata"`
	}
	if err := json.Unmarshal(pushed.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	operationID, ok := envelope.Metadata["id"].(string)
	if !ok || operationID == "" {
		t.Fatalf("push response missing operation ID: %s", pushed.Body.String())
	}
	var image model.IncusImage
	if err := db.First(&image).Error; err != nil {
		t.Fatal(err)
	}
	if image.OS != "Ubuntu" || image.Architecture != "x86_64" || image.Fingerprint == "" {
		t.Fatalf("stored image metadata = %+v", image)
	}
	destinationRegistry := model.Registry{Name: "archive", ImageType: model.ImageTypeIncus, Visibility: model.VisibilityPrivate, OwnerType: "user", OwnerID: owner.ID, QuotaLimit: 1 << 30}
	if err := db.Create(&destinationRegistry).Error; err != nil {
		t.Fatal(err)
	}
	copyRequest := httptest.NewRequest(http.MethodPost, "/api/v1/images/copies", strings.NewReader(`{"source":"ubuntu/24.04/cloud","destination":"archive/ubuntu/24.04/cloud","image_type":"incus"}`)).WithContext(ownerContext)
	copyResponse := httptest.NewRecorder()
	router.ServeHTTP(copyResponse, copyRequest)
	if copyResponse.Code != http.StatusCreated {
		t.Fatalf("image copy status=%d body=%s", copyResponse.Code, copyResponse.Body.String())
	}
	var copied model.IncusImage
	if err := db.Where("registry_id = ?", destinationRegistry.ID).First(&copied).Error; err != nil || copied.Fingerprint != image.Fingerprint {
		t.Fatalf("copied image = %+v, err=%v", copied, err)
	}
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/1.0/images?recursion=1", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), image.Fingerprint) {
		t.Fatalf("public image list status=%d body=%s", list.Code, list.Body.String())
	}
	detail := httptest.NewRecorder()
	router.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/1.0/images/"+image.Fingerprint, nil))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "ubuntu/24.04/cloud") {
		t.Fatalf("image detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	aliases := httptest.NewRecorder()
	router.ServeHTTP(aliases, httptest.NewRequest(http.MethodGet, "/1.0/images/"+image.Fingerprint+"/aliases", nil))
	if aliases.Code != http.StatusOK || !strings.Contains(aliases.Body.String(), "ubuntu/24.04/cloud") {
		t.Fatalf("image aliases status=%d body=%s", aliases.Code, aliases.Body.String())
	}
	deletedAlias := httptest.NewRecorder()
	router.ServeHTTP(deletedAlias, httptest.NewRequest(http.MethodDelete, "/1.0/images/"+image.Fingerprint+"/aliases?name=ubuntu%2F24.04%2Fcloud", nil).WithContext(ownerContext))
	if deletedAlias.Code != http.StatusOK {
		t.Fatalf("alias delete status=%d body=%s", deletedAlias.Code, deletedAlias.Body.String())
	}
	if err := db.Create(&model.IncusAlias{RegistryID: image.RegistryID, IncusImageID: image.ID, Name: "ubuntu/24.04/cloud"}).Error; err != nil {
		t.Fatal(err)
	}
	exported := httptest.NewRecorder()
	router.ServeHTTP(exported, httptest.NewRequest(http.MethodGet, "/1.0/images/"+image.Fingerprint+"/export", nil))
	if exported.Code != http.StatusOK || !strings.Contains(exported.Body.String(), "rootfs payload") {
		t.Fatalf("image export status=%d body=%s", exported.Code, exported.Body.String())
	}
	deleted := httptest.NewRecorder()
	router.ServeHTTP(deleted, httptest.NewRequest(http.MethodDelete, "/1.0/images/"+image.Fingerprint, nil).WithContext(ownerContext))
	if deleted.Code != http.StatusOK {
		t.Fatalf("image delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	completed := httptest.NewRecorder()
	router.ServeHTTP(completed, httptest.NewRequest(http.MethodGet, "/1.0/operations/"+operationID+"/wait", nil).WithContext(ownerContext))
	if completed.Code != http.StatusOK || !strings.Contains(completed.Body.String(), `"status":"Success"`) {
		t.Fatalf("operation wait status=%d body=%s", completed.Code, completed.Body.String())
	}
}

func TestIncusProtocolRejectsAnonymousWriteAndServesSimpleStreams(t *testing.T) {
	_, _, _, router := newIncusTestRouter(t)
	write := httptest.NewRecorder()
	router.ServeHTTP(write, httptest.NewRequest(http.MethodPost, "/1.0/images?registry=library", strings.NewReader("")))
	if write.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous push status=%d body=%s", write.Code, write.Body.String())
	}
	index := httptest.NewRecorder()
	router.ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/streams/v1/index.json", nil))
	if index.Code != http.StatusOK || !strings.Contains(index.Body.String(), `"format":"index:1.0"`) {
		t.Fatalf("simplestreams index status=%d body=%s", index.Code, index.Body.String())
	}
	images := httptest.NewRecorder()
	router.ServeHTTP(images, httptest.NewRequest(http.MethodGet, "/streams/v1/images.json", nil))
	if images.Code != http.StatusOK || !strings.Contains(images.Body.String(), `"format":"products:1.0"`) {
		t.Fatalf("simplestreams images status=%d body=%s", images.Code, images.Body.String())
	}
	info := httptest.NewRecorder()
	router.ServeHTTP(info, httptest.NewRequest(http.MethodGet, "/1.0", nil))
	if info.Code != http.StatusOK || !strings.Contains(info.Body.String(), `"api_version":"1.0"`) {
		t.Fatalf("Incus server info status=%d body=%s", info.Code, info.Body.String())
	}
}
