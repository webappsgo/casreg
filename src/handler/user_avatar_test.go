package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

type avatarMemoryStorage struct {
	files map[string][]byte
}

func (s *avatarMemoryStorage) key(registry, repository, digest string) string {
	return strings.Join([]string{registry, repository, digest}, "/")
}

func (s *avatarMemoryStorage) Get(registry, repository, digest string) (io.ReadCloser, error) {
	data, ok := s.files[s.key(registry, repository, digest)]
	if !ok {
		return nil, errors.New("avatar not found")
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (s *avatarMemoryStorage) Put(registry, repository string, reader io.Reader, _ int64) (string, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	s.files[s.key(registry, repository, digest)] = data
	return digest, nil
}

func (s *avatarMemoryStorage) Delete(registry, repository, digest string) error {
	delete(s.files, s.key(registry, repository, digest))
	return nil
}

func (s *avatarMemoryStorage) Exists(registry, repository, digest string) (bool, error) {
	_, ok := s.files[s.key(registry, repository, digest)]
	return ok, nil
}

func (s *avatarMemoryStorage) List(registry, repository string) ([]string, error) {
	var digests []string
	prefix := registry + "/" + repository + "/"
	for key := range s.files {
		if strings.HasPrefix(key, prefix) {
			digests = append(digests, strings.TrimPrefix(key, prefix))
		}
	}
	return digests, nil
}

var _ storage.Storage = (*avatarMemoryStorage)(nil)

func TestUserAvatarUploadStoresRasterVariantsAndProtectsPrivateFiles(t *testing.T) {
	db, user := userSettingsTestDB(t)
	store := &avatarMemoryStorage{files: map[string][]byte{}}
	imageData := avatarPNG(t, 64, 96)
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", "avatar.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(imageData); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/avatar", body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &user))
	response := httptest.NewRecorder()
	UserAvatarAPI(db, store).ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"type": "upload"`) {
		t.Fatalf("avatar upload status=%d body=%s", response.Code, response.Body.String())
	}
	var saved model.User
	if err := db.First(&saved, user.ID).Error; err != nil {
		t.Fatal(err)
	}
	variants := decodeAvatarVariants(saved.AvatarFiles)
	for _, name := range []string{"original", "256", "128", "64", "32"} {
		if variants[name].Digest == "" || variants[name].ContentType != "image/png" {
			t.Fatalf("avatar variant %q is missing: %+v", name, variants)
		}
	}
	var profile struct {
		Data struct {
			Type string            `json:"type"`
			URLs map[string]string `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.Data.Type != "upload" || profile.Data.URLs["original"] == "" || profile.Data.URLs["256"] == "" {
		t.Fatalf("avatar response lacks variant URLs: %s", response.Body.String())
	}

	if err := db.Model(&model.User{}).Where("id = ?", user.ID).Update("visibility", model.VisibilityPrivate).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/uploads/avatars/{filename}", UserAvatarFile(db, store))
	privateRequest := httptest.NewRequest(http.MethodGet, "/uploads/avatars/user_"+fmt.Sprint(user.ID)+"_64.png", nil)
	privateResponse := httptest.NewRecorder()
	router.ServeHTTP(privateResponse, privateRequest)
	if privateResponse.Code != http.StatusNotFound {
		t.Fatalf("anonymous private avatar status=%d body=%s", privateResponse.Code, privateResponse.Body.String())
	}
	ownerRequest := httptest.NewRequest(http.MethodGet, "/uploads/avatars/user_"+fmt.Sprint(user.ID)+"_64.png", nil)
	ownerRequest = ownerRequest.WithContext(context.WithValue(ownerRequest.Context(), middleware.UserContextKey, &user))
	ownerResponse := httptest.NewRecorder()
	router.ServeHTTP(ownerResponse, ownerRequest)
	if ownerResponse.Code != http.StatusOK || ownerResponse.Header().Get("X-Content-Type-Options") != "nosniff" || ownerResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("owner avatar response status=%d headers=%v", ownerResponse.Code, ownerResponse.Header())
	}
}

func TestAvatarDecoderRejectsSVGAndSmallImages(t *testing.T) {
	for _, data := range [][]byte{[]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), avatarPNG(t, 32, 32)} {
		if _, _, _, err := decodeAvatar(data); err == nil {
			t.Fatal("invalid avatar was accepted")
		}
	}
}

func TestOrganizationAvatarUploadAndPrivateServing(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserPreference{}, &model.Organization{}, &model.OrganizationMember{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "avatar-owner", Email: "avatar-owner@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	organization := model.Organization{Name: "avatar-team", Visibility: model.VisibilityPublic, IsPublic: true}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: organization.ID, UserID: owner.ID, Role: model.OrgRoleOwner}).Error; err != nil {
		t.Fatal(err)
	}
	store := &avatarMemoryStorage{files: map[string][]byte{}}
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	part, err := writer.CreateFormFile("file", "organization.png")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(avatarPNG(t, 64, 64)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/orgs/{slug}/avatar", OrganizationAvatarAPI(db, store))
	router.Post("/orgs/{slug}/avatar", OrganizationAvatarAPI(db, store))
	router.Get("/uploads/avatars/{filename}", UserAvatarFile(db, store))
	request := httptest.NewRequest(http.MethodPost, "/orgs/avatar-team/avatar", body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &owner))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "org_"+fmt.Sprint(organization.ID)+"_256.png") {
		t.Fatalf("organization avatar upload status=%d body=%s", response.Code, response.Body.String())
	}
	publicGet := httptest.NewRecorder()
	router.ServeHTTP(publicGet, httptest.NewRequest(http.MethodGet, "/orgs/avatar-team/avatar", nil))
	if publicGet.Code != http.StatusOK || !strings.Contains(publicGet.Body.String(), "org_"+fmt.Sprint(organization.ID)+"_256.png") {
		t.Fatalf("public organization avatar GET status=%d body=%s", publicGet.Code, publicGet.Body.String())
	}
	if err := db.Model(&model.Organization{}).Where("id = ?", organization.ID).Update("visibility", model.VisibilityPrivate).Error; err != nil {
		t.Fatal(err)
	}
	file := httptest.NewRequest(http.MethodGet, "/uploads/avatars/org_"+fmt.Sprint(organization.ID)+"_64.png", nil)
	denied := httptest.NewRecorder()
	router.ServeHTTP(denied, file)
	if denied.Code != http.StatusNotFound {
		t.Fatalf("anonymous private organization avatar status=%d", denied.Code)
	}
	file = file.WithContext(context.WithValue(file.Context(), middleware.UserContextKey, &owner))
	allowed := httptest.NewRecorder()
	router.ServeHTTP(allowed, file)
	if allowed.Code != http.StatusOK || allowed.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("member private organization avatar status=%d headers=%v", allowed.Code, allowed.Header())
	}
}

func avatarPNG(t *testing.T, width, height int) []byte {
	t.Helper()
	image := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			image.Set(x, y, color.RGBA{R: uint8(x), G: uint8(y), B: 120, A: 255})
		}
	}
	var output bytes.Buffer
	if err := png.Encode(&output, image); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
