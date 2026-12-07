package handler

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/ulikunitz/xz"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

const (
	maxIncusMetadataSize = 32 << 20
	maxIncusRootFSSize   = 20 << 30
	incusStorageName     = "incus"
)

type incusEnvelope struct {
	Type       string `json:"type"`
	Status     string `json:"status"`
	StatusCode int    `json:"status_code"`
	Operation  string `json:"operation,omitempty"`
	Error      string `json:"error,omitempty"`
	Metadata   any    `json:"metadata"`
}

type incusImageMetadata struct {
	Fingerprint  string             `json:"fingerprint"`
	Filename     string             `json:"filename"`
	Size         int64              `json:"size"`
	Public       bool               `json:"public"`
	Architecture string             `json:"architecture"`
	Type         string             `json:"type"`
	Properties   map[string]string  `json:"properties"`
	Aliases      []model.IncusAlias `json:"aliases"`
	CreatedAt    time.Time          `json:"created_at"`
}

type incusCountHashReader struct {
	reader io.Reader
	hash   hash.Hash
	n      int64
}

func (r *incusCountHashReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	if n > 0 {
		r.n += int64(n)
		_, _ = r.hash.Write(buffer[:n])
	}
	return n, err
}

func writeIncusEnvelope(w http.ResponseWriter, r *http.Request, status int, kind, message string, metadata any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	response := incusEnvelope{Type: kind, Status: message, StatusCode: status, Metadata: metadata}
	if status >= http.StatusBadRequest {
		response.Status = "Failure"
		response.Error = message
	}
	_ = json.NewEncoder(w).Encode(response)
}

func incusError(w http.ResponseWriter, r *http.Request, status int, message string) {
	writeIncusEnvelope(w, r, status, "error", message, nil)
}

// IncusServerInfo serves the public Incus-compatible server information.
func IncusServerInfo(version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			incusError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		metadata := map[string]any{
			"api_extensions": []string{"images", "image_aliases", "image_export", "operations", "simplestreams"},
			"api_status":     "stable",
			"api_version":    "1.0",
			"auth":           "untrusted",
			"auth_methods":   []string{"bearer"},
			"public":         true,
			"environment": map[string]any{
				"server":         "casreg",
				"server_version": version,
				"api_extensions": []string{"images", "image_aliases", "image_export", "operations", "simplestreams"},
			},
		}
		writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", metadata)
	}
}

// IncusImages handles image listing, upload, detail, export, aliases and delete.
func IncusImages(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/1.0/images" {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				listIncusImages(db, w, r)
			case http.MethodPost:
				createIncusImage(db, store, w, r)
			default:
				w.Header().Set("Allow", "GET, HEAD, POST")
				incusError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			}
			return
		}
		if strings.Contains(r.URL.Path, "/aliases") {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				listIncusAliases(db, w, r)
			case http.MethodPost:
				createIncusAlias(db, w, r)
			case http.MethodDelete:
				deleteIncusAlias(db, w, r)
			default:
				w.Header().Set("Allow", "GET, HEAD, POST, DELETE")
				incusError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			}
			return
		}
		fingerprint := chi.URLParam(r, "fingerprint")
		if fingerprint == "" {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			if len(parts) >= 3 {
				fingerprint = parts[2]
			}
		}
		image, ok := findIncusImage(db, fingerprint, r.URL.Query().Get("registry"))
		if !ok || !incusImageReadable(db, image, middleware.GetUserFromContext(r.Context())) {
			incusError(w, r, http.StatusNotFound, "image does not exist")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/export") {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				incusError(w, r, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			exportIncusImage(db, store, image, w, r)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			aliases := []model.IncusAlias{}
			if err := db.Where("incus_image_id = ?", image.ID).Order("name ASC").Find(&aliases).Error; err != nil {
				incusError(w, r, http.StatusInternalServerError, "unable to read image aliases")
				return
			}
			writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", incusImageData(image, aliases))
		case http.MethodDelete:
			deleteIncusImage(db, store, image, w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, DELETE")
			incusError(w, r, http.StatusMethodNotAllowed, "method not allowed")
		}
	}
}

func listIncusImages(db *gorm.DB, w http.ResponseWriter, r *http.Request) {
	recursion, err := config.ParseBool(r.URL.Query().Get("recursion"), false)
	if err != nil {
		incusError(w, r, http.StatusBadRequest, "invalid recursion parameter")
		return
	}
	var images []model.IncusImage
	if err := db.Order("created_at DESC").Find(&images).Error; err != nil {
		incusError(w, r, http.StatusInternalServerError, "unable to list images")
		return
	}
	user := middleware.GetUserFromContext(r.Context())
	metadata := make([]incusImageMetadata, 0, len(images))
	for _, image := range images {
		if !incusImageReadable(db, image, user) {
			continue
		}
		var aliases []model.IncusAlias
		if err := db.Where("incus_image_id = ?", image.ID).Order("name ASC").Find(&aliases).Error; err != nil {
			incusError(w, r, http.StatusInternalServerError, "unable to list image aliases")
			return
		}
		metadata = append(metadata, incusImageData(image, aliases))
	}
	if recursion {
		writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", metadata)
		return
	}
	urls := make([]string, 0, len(metadata))
	for _, image := range metadata {
		urls = append(urls, "/1.0/images/"+url.PathEscape(image.Fingerprint))
	}
	writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", urls)
}

func createIncusImage(db *gorm.DB, store storage.Storage, w http.ResponseWriter, r *http.Request) {
	isPublic, err := config.ParseBool(r.URL.Query().Get("public"), false)
	if err != nil {
		incusError(w, r, http.StatusBadRequest, "invalid public parameter")
		return
	}
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		incusError(w, r, http.StatusUnauthorized, "authentication is required")
		return
	}
	if store == nil {
		incusError(w, r, http.StatusServiceUnavailable, "image storage is unavailable")
		return
	}
	registry, ok := incusWriteRegistry(db, r, user)
	if !ok {
		incusError(w, r, http.StatusForbidden, "registry write permission is required")
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data;") {
		incusError(w, r, http.StatusUnsupportedMediaType, "multipart metadata and rootfs parts are required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIncusMetadataSize+maxIncusRootFSSize+1<<20)
	reader, err := r.MultipartReader()
	if err != nil {
		incusError(w, r, http.StatusBadRequest, "invalid multipart image upload")
		return
	}
	image := model.IncusImage{RegistryID: registry.ID, IsPublic: registry.IsGlobal || isPublic, PushedBy: user.ID, ImageType: "container"}
	imageStored := false
	defer func() {
		if !imageStored {
			deleteUnreferencedIncusObjects(db, store, image)
		}
	}()
	var metadataArchive []byte
	for {
		part, nextErr := reader.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			incusError(w, r, http.StatusBadRequest, "invalid multipart image upload")
			return
		}
		var maxSize int64
		switch part.FormName() {
		case "metadata":
			if image.MetadataDigest != "" {
				_ = part.Close()
				incusError(w, r, http.StatusBadRequest, "metadata part was provided more than once")
				return
			}
			maxSize = maxIncusMetadataSize
		case "rootfs":
			if image.RootFSDigest != "" {
				_ = part.Close()
				incusError(w, r, http.StatusBadRequest, "rootfs part was provided more than once")
				return
			}
			maxSize = maxIncusRootFSSize
		default:
			_ = part.Close()
			incusError(w, r, http.StatusBadRequest, "unexpected multipart image part")
			return
		}
		var source io.Reader = part
		if part.FormName() == "metadata" {
			metadataArchive, err = io.ReadAll(io.LimitReader(part, maxSize+1))
			if err != nil || int64(len(metadataArchive)) > maxSize {
				_ = part.Close()
				incusError(w, r, http.StatusRequestEntityTooLarge, "metadata archive is invalid or exceeds its size limit")
				return
			}
			source = bytes.NewReader(metadataArchive)
		}
		counter := &incusCountHashReader{reader: io.LimitReader(source, maxSize+1), hash: sha256.New()}
		digest, putErr := store.Put(incusStorageName, "pending", counter, -1)
		_ = part.Close()
		if putErr != nil || counter.n > maxSize {
			if digest != "" {
				var references int64
				if db.Model(&model.IncusImage{}).Where("metadata_digest = ? OR root_fs_digest = ?", digest, digest).Count(&references).Error == nil && references == 0 {
					_ = store.Delete(incusStorageName, "pending", digest)
				}
			}
			if putErr != nil {
				incusError(w, r, http.StatusServiceUnavailable, "unable to store image part")
				return
			}
			incusError(w, r, http.StatusRequestEntityTooLarge, "image part is invalid or exceeds its size limit")
			return
		}
		switch part.FormName() {
		case "metadata":
			image.MetadataDigest, image.MetadataSize = digest, counter.n
		case "rootfs":
			image.RootFSDigest, image.RootFSSize = digest, counter.n
		}
	}
	if image.MetadataDigest == "" || image.RootFSDigest == "" || image.MetadataSize == 0 || image.RootFSSize == 0 {
		incusError(w, r, http.StatusBadRequest, "metadata and rootfs parts are required")
		return
	}
	properties, err := parseIncusMetadata(metadataArchive)
	if err != nil {
		incusError(w, r, http.StatusBadRequest, "metadata archive is invalid")
		return
	}
	image.OS = properties.OS
	image.Release = properties.Release
	image.Variant = properties.Variant
	image.Architecture = properties.Architecture
	image.ImageType = properties.Type
	image.Fingerprint, err = combinedIncusFingerprint(store, image.MetadataDigest, image.RootFSDigest)
	if err != nil {
		incusError(w, r, http.StatusServiceUnavailable, "unable to fingerprint stored image")
		return
	}
	if alias := strings.TrimSpace(r.URL.Query().Get("alias")); alias != "" {
		if !validIncusAlias(alias) {
			incusError(w, r, http.StatusBadRequest, "image alias is invalid")
			return
		}
	}
	if err := model.CheckAndEnforceQuota(db, model.EntityTypeRegistry, registry.ID, model.ResourceTypeStorage, image.MetadataSize+image.RootFSSize); err != nil || !registry.HasQuotaSpace(image.MetadataSize+image.RootFSSize) {
		incusError(w, r, http.StatusInsufficientStorage, "registry storage quota would be exceeded")
		return
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		var currentRegistry model.Registry
		if err := tx.First(&currentRegistry, registry.ID).Error; err != nil {
			return err
		}
		if !currentRegistry.HasQuotaSpace(image.MetadataSize + image.RootFSSize) {
			return errors.New("registry quota limit exceeded")
		}
		if err := tx.Create(&image).Error; err != nil {
			return err
		}
		if alias := strings.TrimSpace(r.URL.Query().Get("alias")); alias != "" {
			return tx.Create(&model.IncusAlias{RegistryID: registry.ID, IncusImageID: image.ID, Name: alias}).Error
		}
		amount := image.MetadataSize + image.RootFSSize
		if err := currentRegistry.UpdateQuotaUsage(tx, amount); err != nil {
			return err
		}
		quota, err := model.GetQuota(tx, model.EntityTypeRegistry, registry.ID, model.ResourceTypeStorage)
		if err == nil {
			return quota.Increment(tx, amount)
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return nil
	}); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			incusError(w, r, http.StatusConflict, "image fingerprint or alias already exists")
			return
		}
		incusError(w, r, http.StatusInternalServerError, "unable to record image upload")
		return
	}
	imageStored = true
	operation := model.IncusOperation{UUID: uuid.NewString(), UserID: user.ID, Operation: "create", Status: "success", ImageID: image.ID, ExpiresAt: time.Now().UTC().Add(24 * time.Hour)}
	if err := db.Create(&operation).Error; err != nil {
		incusError(w, r, http.StatusInternalServerError, "unable to record image operation")
		return
	}
	location := "/1.0/operations/" + operation.UUID
	w.Header().Set("Location", location)
	writeIncusEnvelope(w, r, http.StatusAccepted, "async", "Operation created", map[string]any{"id": operation.UUID, "class": "task", "description": "Creating image", "status": "Success", "status_code": http.StatusOK, "resources": map[string][]string{"images": {"/1.0/images/" + image.Fingerprint}}, "metadata": map[string]any{}, "may_cancel": false, "created_at": operation.CreatedAt})
}

func incusWriteRegistry(db *gorm.DB, r *http.Request, user *model.User) (model.Registry, bool) {
	name := strings.TrimSpace(r.URL.Query().Get("registry"))
	if name != "" {
		var registry model.Registry
		if err := db.Where("name = ?", name).First(&registry).Error; err != nil || registry.ImageType != model.ImageTypeIncus || !registryOwner(db, registry, user) {
			return model.Registry{}, false
		}
		return registry, true
	}
	if user.IsAdmin() {
		var global model.Registry
		if err := db.Where("image_type = ? AND is_global = ?", model.ImageTypeIncus, true).First(&global).Error; err == nil {
			return global, true
		}
	}
	var registries []model.Registry
	if err := db.Order("id ASC").Find(&registries).Error; err != nil {
		return model.Registry{}, false
	}
	for _, registry := range registries {
		if registry.ImageType == model.ImageTypeIncus && registryOwner(db, registry, user) {
			return registry, true
		}
	}
	return model.Registry{}, false
}

func incusImageReadable(db *gorm.DB, image model.IncusImage, user *model.User) bool {
	var registry model.Registry
	if db.First(&registry, image.RegistryID).Error != nil {
		return false
	}
	return registry.ImageType == model.ImageTypeIncus && (registryOwner(db, registry, user) || registryPrivateAccess(db, registry, user) || image.IsPublic && registryPublic(registry))
}

func findIncusImage(db *gorm.DB, reference, registryName string) (model.IncusImage, bool) {
	reference = strings.TrimSpace(reference)
	if reference == "" || len(reference) > 255 || strings.ContainsAny(reference, "/\\\x00") {
		var alias model.IncusAlias
		query := db.Where("name = ?", reference)
		if registryName != "" {
			query = query.Joins("JOIN incus_images ON incus_images.id = incus_aliases.incus_image_id").Joins("JOIN registries ON registries.id = incus_images.registry_id").Where("registries.name = ?", registryName)
		}
		if err := query.First(&alias).Error; err != nil {
			return model.IncusImage{}, false
		}
		var image model.IncusImage
		if err := db.First(&image, alias.IncusImageID).Error; err != nil {
			return model.IncusImage{}, false
		}
		return image, true
	}
	query := db.Where("fingerprint = ?", strings.ToLower(reference))
	if registryName != "" {
		query = query.Joins("JOIN registries ON registries.id = incus_images.registry_id").Where("registries.name = ?", registryName)
	}
	var image model.IncusImage
	if err := query.First(&image).Error; err != nil {
		return model.IncusImage{}, false
	}
	return image, true
}

func incusImageData(image model.IncusImage, aliases []model.IncusAlias) incusImageMetadata {
	properties := map[string]string{"os": image.OS, "release": image.Release, "variant": image.Variant, "architecture": image.Architecture}
	for key, value := range properties {
		if value == "" {
			delete(properties, key)
		}
	}
	return incusImageMetadata{Fingerprint: image.Fingerprint, Filename: image.Fingerprint, Size: image.MetadataSize + image.RootFSSize, Public: image.IsPublic, Architecture: image.Architecture, Type: image.ImageType, Properties: properties, Aliases: aliases, CreatedAt: image.CreatedAt}
}

func validIncusAlias(value string) bool {
	if value == "" || len(value) > 255 || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") || strings.ContainsAny(value, "\\\x00?#%") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		for _, r := range segment {
			valid := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r)
			if !valid {
				return false
			}
		}
	}
	return true
}

func createIncusAlias(db *gorm.DB, w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		incusError(w, r, http.StatusUnauthorized, "authentication is required")
		return
	}
	fingerprint := chi.URLParam(r, "fingerprint")
	image, ok := findIncusImage(db, fingerprint, r.URL.Query().Get("registry"))
	if !ok {
		incusError(w, r, http.StatusNotFound, "image does not exist")
		return
	}
	var registry model.Registry
	if db.First(&registry, image.RegistryID).Error != nil || !registryOwner(db, registry, user) {
		incusError(w, r, http.StatusForbidden, "registry write permission is required")
		return
	}
	var request struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request); err != nil || !validIncusAlias(request.Name) || len(request.Description) > 1024 {
		incusError(w, r, http.StatusBadRequest, "alias request is invalid")
		return
	}
	alias := model.IncusAlias{RegistryID: image.RegistryID, IncusImageID: image.ID, Name: request.Name, Description: request.Description}
	if err := db.Create(&alias).Error; err != nil {
		incusError(w, r, http.StatusConflict, "alias already exists")
		return
	}
	writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", map[string]any{"name": alias.Name, "description": alias.Description})
}

func listIncusAliases(db *gorm.DB, w http.ResponseWriter, r *http.Request) {
	image, ok := findIncusImage(db, chi.URLParam(r, "fingerprint"), r.URL.Query().Get("registry"))
	if !ok || !incusImageReadable(db, image, middleware.GetUserFromContext(r.Context())) {
		incusError(w, r, http.StatusNotFound, "image does not exist")
		return
	}
	var aliases []model.IncusAlias
	if err := db.Where("incus_image_id = ?", image.ID).Order("name ASC").Find(&aliases).Error; err != nil {
		incusError(w, r, http.StatusInternalServerError, "unable to read image aliases")
		return
	}
	writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", aliases)
}

func deleteIncusAlias(db *gorm.DB, w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	image, ok := findIncusImage(db, chi.URLParam(r, "fingerprint"), r.URL.Query().Get("registry"))
	if !ok {
		incusError(w, r, http.StatusNotFound, "image does not exist")
		return
	}
	var registry model.Registry
	if user == nil || db.First(&registry, image.RegistryID).Error != nil || !registryOwner(db, registry, user) {
		incusError(w, r, http.StatusForbidden, "registry write permission is required")
		return
	}
	name := chi.URLParam(r, "name")
	if name == "" {
		name = r.URL.Query().Get("name")
	}
	var alias model.IncusAlias
	if err := db.Where("incus_image_id = ? AND name = ?", image.ID, name).First(&alias).Error; err != nil {
		incusError(w, r, http.StatusNotFound, "alias does not exist")
		return
	}
	if err := db.Unscoped().Delete(&alias).Error; err != nil {
		incusError(w, r, http.StatusInternalServerError, "unable to delete alias")
		return
	}
	writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", map[string]bool{"deleted": true})
}

func deleteIncusImage(db *gorm.DB, store storage.Storage, image model.IncusImage, w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	var registry model.Registry
	if user == nil || db.First(&registry, image.RegistryID).Error != nil || !registryOwner(db, registry, user) {
		incusError(w, r, http.StatusForbidden, "registry write permission is required")
		return
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("incus_image_id = ?", image.ID).Delete(&model.IncusAlias{}).Error; err != nil {
			return err
		}
		if err := tx.Delete(&image).Error; err != nil {
			return err
		}
		amount := image.MetadataSize + image.RootFSSize
		if err := registry.UpdateQuotaUsage(tx, -amount); err != nil {
			return err
		}
		quota, err := model.GetQuota(tx, model.EntityTypeRegistry, registry.ID, model.ResourceTypeStorage)
		if err == nil {
			return quota.Decrement(tx, amount)
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return nil
	}); err != nil {
		incusError(w, r, http.StatusInternalServerError, "unable to delete image")
		return
	}
	deleteUnreferencedIncusObjects(db, store, image)
	writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", map[string]bool{"deleted": true})
}

func exportIncusImage(db *gorm.DB, store storage.Storage, image model.IncusImage, w http.ResponseWriter, r *http.Request) {
	if store == nil {
		incusError(w, r, http.StatusServiceUnavailable, "image storage is unavailable")
		return
	}
	metadata, err := store.Get(incusStorageName, "pending", image.MetadataDigest)
	if err != nil {
		incusError(w, r, http.StatusServiceUnavailable, "image metadata is unavailable")
		return
	}
	defer func() { _ = metadata.Close() }()
	rootfs, err := store.Get(incusStorageName, "pending", image.RootFSDigest)
	if err != nil {
		incusError(w, r, http.StatusServiceUnavailable, "image rootfs is unavailable")
		return
	}
	defer func() { _ = rootfs.Close() }()
	if r.Method == http.MethodGet {
		if err := model.RecordIncusPull(db, image.ID, time.Now().UTC()); err != nil {
			incusError(w, r, http.StatusInternalServerError, "unable to record image pull")
			return
		}
	}
	w.Header().Set("Content-Type", "multipart/form-data; boundary=casreg-incus-export")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	writer := multipart.NewWriter(w)
	_ = writer.SetBoundary("casreg-incus-export")
	metadataPart, err := writer.CreateFormFile("metadata", "lxd.tar.xz")
	if err == nil {
		_, err = io.Copy(metadataPart, metadata)
	}
	if err == nil {
		var part io.Writer
		part, err = writer.CreateFormFile("rootfs", "rootfs")
		if err == nil {
			_, err = io.Copy(part, rootfs)
		}
	}
	if err == nil {
		_ = writer.Close()
	}
}

// IncusOperations exposes upload completion to the initiating user.
func IncusOperations(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			incusError(w, r, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			incusError(w, r, http.StatusUnauthorized, "authentication is required")
			return
		}
		id := chi.URLParam(r, "uuid")
		var operation model.IncusOperation
		if err := db.Where("uuid = ? AND expires_at > ?", id, time.Now().UTC()).First(&operation).Error; err != nil {
			incusError(w, r, http.StatusNotFound, "operation does not exist")
			return
		}
		if !user.IsAdmin() && operation.UserID != user.ID {
			incusError(w, r, http.StatusNotFound, "operation does not exist")
			return
		}
		metadata := map[string]any{"id": operation.UUID, "class": "task", "description": "Creating image", "status": incusOperationStatus(operation.Status), "status_code": http.StatusOK, "created_at": operation.CreatedAt, "updated_at": operation.UpdatedAt, "may_cancel": false, "metadata": map[string]any{}}
		if operation.Error != "" {
			metadata["err"] = operation.Error
		}
		writeIncusEnvelope(w, r, http.StatusOK, "sync", "Success", metadata)
	}
}

// CopyIncusImage duplicates image metadata and alias references across registries.
func CopyIncusImage(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var request struct {
			Source              string `json:"source"`
			SourceRegistry      string `json:"source_registry"`
			Destination         string `json:"destination"`
			DestinationRegistry string `json:"destination_registry"`
			ImageType           string `json:"image_type"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request); err != nil || request.Source == "" || request.Destination == "" || request.ImageType != "incus" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Incus image copy request is invalid", nil)
			return
		}
		source, exists := findIncusImage(db, request.Source, request.SourceRegistry)
		if !exists || !incusImageReadable(db, source, user) {
			writeError(w, r, http.StatusNotFound, "IMAGE_NOT_FOUND", "Source image does not exist", nil)
			return
		}
		destinationRegistryName := strings.TrimSpace(request.DestinationRegistry)
		destinationAlias := request.Destination
		if destinationRegistryName == "" {
			if first, rest, found := strings.Cut(request.Destination, "/"); found {
				var candidate model.Registry
				if db.Where("name = ?", first).First(&candidate).Error == nil && registryOwner(db, candidate, user) {
					destinationRegistryName, destinationAlias = first, rest
				}
			}
		}
		writeRequest := r.Clone(r.Context())
		requestURL := *r.URL
		writeRequest.URL = &requestURL
		if destinationRegistryName != "" {
			query := writeRequest.URL.Query()
			query.Set("registry", destinationRegistryName)
			writeRequest.URL.RawQuery = query.Encode()
		}
		destinationRegistry, allowed := incusWriteRegistry(db, writeRequest, user)
		if !allowed {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Destination registry write permission is required", nil)
			return
		}
		if !validIncusAlias(destinationAlias) {
			writeError(w, r, http.StatusBadRequest, "INVALID_ALIAS", "Destination alias is invalid", nil)
			return
		}
		amount := source.MetadataSize + source.RootFSSize
		if !destinationRegistry.HasQuotaSpace(amount) || model.CheckAndEnforceQuota(db, model.EntityTypeRegistry, destinationRegistry.ID, model.ResourceTypeStorage, amount) != nil {
			writeError(w, r, http.StatusInsufficientStorage, "QUOTA_EXCEEDED", "Destination registry storage quota would be exceeded", nil)
			return
		}
		copyImage := source
		copyImage.Base = model.Base{}
		copyImage.RegistryID = destinationRegistry.ID
		copyImage.PushedBy = user.ID
		copyImage.IsPublic = source.IsPublic && registryPublic(destinationRegistry)
		copyImage.PullCount = 0
		if err := db.Transaction(func(tx *gorm.DB) error {
			var currentRegistry model.Registry
			if err := tx.First(&currentRegistry, destinationRegistry.ID).Error; err != nil {
				return err
			}
			if !currentRegistry.HasQuotaSpace(amount) {
				return errors.New("registry quota limit exceeded")
			}
			if err := tx.Create(&copyImage).Error; err != nil {
				return err
			}
			if err := tx.Create(&model.IncusAlias{RegistryID: destinationRegistry.ID, IncusImageID: copyImage.ID, Name: destinationAlias}).Error; err != nil {
				return err
			}
			if err := currentRegistry.UpdateQuotaUsage(tx, amount); err != nil {
				return err
			}
			quota, err := model.GetQuota(tx, model.EntityTypeRegistry, destinationRegistry.ID, model.ResourceTypeStorage)
			if err == nil {
				return quota.Increment(tx, amount)
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			return nil
		}); err != nil {
			writeError(w, r, http.StatusConflict, "COPY_FAILED", "Unable to create destination image reference", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, incusImageData(copyImage, []model.IncusAlias{{RegistryID: destinationRegistry.ID, IncusImageID: copyImage.ID, Name: destinationAlias}}))
	}
}

// SimplestreamsIndex serves the public Incus simplestreams catalog index.
func SimplestreamsIndex(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, err := publicIncusImages(db); err != nil {
			http.Error(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=60")
		if r.Method == http.MethodHead {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"format": "index:1.0", "updated": time.Now().UTC().Unix(), "index": map[string]any{"images": map[string]any{"datatype": "image-downloads", "path": "images.json", "updated": time.Now().UTC().Unix()}}})
	}
}

// SimplestreamsImages returns the public Incus images in simplestreams format.
func SimplestreamsImages(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		images, err := publicIncusImages(db)
		if err != nil {
			http.Error(w, "catalog unavailable", http.StatusInternalServerError)
			return
		}
		products := make(map[string]any, len(images))
		for _, image := range images {
			var aliases []model.IncusAlias
			if err := db.Where("incus_image_id = ?", image.ID).Order("name ASC").Find(&aliases).Error; err != nil {
				http.Error(w, "catalog unavailable", http.StatusInternalServerError)
				return
			}
			for _, alias := range aliases {
				productID := path.Join(alias.Name, image.Architecture)
				products[productID] = map[string]any{"os": image.OS, "release": image.Release, "release_title": image.Release, "variant": image.Variant, "arch": image.Architecture, "versions": map[string]any{image.CreatedAt.UTC().Format("20060102_1504"): map[string]any{"items": map[string]any{
					"lxd.tar.xz": map[string]any{"ftype": "lxd.tar.xz", "path": "/streams/v1/images/" + image.Fingerprint + "/lxd.tar.xz", "size": image.MetadataSize, "sha256": image.MetadataDigest},
					"rootfs":     map[string]any{"ftype": "rootfs", "path": "/streams/v1/images/" + image.Fingerprint + "/rootfs", "size": image.RootFSSize, "sha256": image.RootFSDigest},
				}}}}
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=60")
		if r.Method == http.MethodHead {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"format": "products:1.0", "updated": time.Now().UTC().Unix(), "products": products})
	}
}

// SimplestreamsImageFile serves one public file referenced by images.json.
func SimplestreamsImageFile(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		image, ok := findIncusImage(db, chi.URLParam(r, "fingerprint"), "")
		if !ok || !image.IsPublic || !incusImageReadable(db, image, nil) {
			http.NotFound(w, r)
			return
		}
		digest := ""
		size := int64(0)
		switch chi.URLParam(r, "file") {
		case "lxd.tar.xz":
			digest, size = image.MetadataDigest, image.MetadataSize
		case "rootfs":
			digest, size = image.RootFSDigest, image.RootFSSize
		default:
			http.NotFound(w, r)
			return
		}
		if store == nil {
			http.Error(w, "image storage is unavailable", http.StatusServiceUnavailable)
			return
		}
		object, err := store.Get(incusStorageName, "pending", digest)
		if err != nil {
			http.Error(w, "image file is unavailable", http.StatusServiceUnavailable)
			return
		}
		defer func() { _ = object.Close() }()
		if r.Method == http.MethodGet {
			if err := model.RecordIncusPull(db, image.ID, time.Now().UTC()); err != nil {
				http.Error(w, "image statistics are unavailable", http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("ETag", `"`+digest+`"`)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodHead {
			return
		}
		if _, err := io.Copy(w, object); err != nil {
			return
		}
	}
}

func publicIncusImages(db *gorm.DB) ([]model.IncusImage, error) {
	var images []model.IncusImage
	if err := db.Where("is_public = ?", true).Order("created_at DESC").Find(&images).Error; err != nil {
		return nil, err
	}
	public := images[:0]
	for _, image := range images {
		var registry model.Registry
		if db.First(&registry, image.RegistryID).Error == nil && registry.ImageType == model.ImageTypeIncus && registryPublic(registry) {
			public = append(public, image)
		}
	}
	return public, nil
}

func findIncusImageSummaries(db *gorm.DB, query, osFilter, archFilter string, page, limit int, order string, since time.Time, excluded []uint) ([]publicImage, int64, error) {
	base := db.Model(&model.IncusImage{}).
		Joins("JOIN registries ON registries.id = incus_images.registry_id").
		Where("incus_images.is_public = ? AND registries.image_type = ? AND (registries.is_public = ? OR registries.visibility = ?)", true, model.ImageTypeIncus, true, model.VisibilityPublic)
	if query != "" {
		needle := "%" + strings.ToLower(query) + "%"
		base = base.Where("(LOWER(incus_images.fingerprint) LIKE ? OR LOWER(incus_images.os) LIKE ? OR LOWER(incus_images.release) LIKE ? OR LOWER(incus_images.variant) LIKE ?)", needle, needle, needle, needle)
	}
	if osFilter != "" {
		base = base.Where("LOWER(incus_images.os) = ?", strings.ToLower(osFilter))
	}
	if archFilter != "" {
		base = base.Where("LOWER(incus_images.architecture) = ?", strings.ToLower(archFilter))
	}
	if !since.IsZero() {
		if order == "popular" {
			base = base.Where("incus_images.created_at < ?", since)
		} else {
			base = base.Where("incus_images.created_at >= ?", since)
		}
	}
	if len(excluded) > 0 {
		base = base.Where("incus_images.id NOT IN ?", excluded)
	}
	var total int64
	if err := base.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	if order != "popular" && order != "spotlight" {
		base = base.Omit("RollingPulls")
	}
	if order == "popular" || order == "spotlight" {
		window := 30 * 24 * time.Hour
		if order == "spotlight" {
			window = 7 * 24 * time.Hour
		}
		cutoff := utcDay(time.Now().UTC().Add(-window))
		base = base.Select("incus_images.*, COALESCE((SELECT SUM(pull_count) FROM pull_stats WHERE resource_type = ? AND resource_id = incus_images.id AND date >= ?), 0) AS rolling_pulls", model.PullResourceIncusImage, cutoff).
			Order("rolling_pulls DESC, incus_images.fingerprint ASC")
	} else {
		base = base.Order("incus_images.created_at DESC, incus_images.fingerprint ASC")
	}
	if page > 0 && limit > 0 {
		base = base.Offset((page - 1) * limit).Limit(limit)
	}
	var images []model.IncusImage
	if err := base.Find(&images).Error; err != nil {
		return nil, 0, err
	}
	result := make([]publicImage, 0, len(images))
	for _, image := range images {
		var registry model.Registry
		if err := db.First(&registry, image.RegistryID).Error; err != nil || !registryPublic(registry) {
			continue
		}
		pushed := image.CreatedAt
		result = append(result, publicImage{
			ResourceType:  model.PullResourceIncusImage,
			RepositoryID:  image.ID,
			RollingPulls:  image.RollingPulls,
			Registry:      registry.Name,
			Name:          image.Fingerprint,
			Title:         registry.Name + "/" + image.Fingerprint,
			Description:   strings.TrimSpace(strings.Join([]string{image.OS, image.Release, image.Variant}, " ")),
			URL:           "/1.0/images/" + image.Fingerprint,
			PullReference: registry.Name + "/" + image.Fingerprint,
			Type:          "Incus",
			OS:            nonEmptyStrings(image.OS),
			Architectures: nonEmptyStrings(image.Architecture),
			LastPushed:    &pushed,
			CreatedAt:     image.CreatedAt,
			UpdatedAt:     image.UpdatedAt,
			PullCount:     image.PullCount,
			Size:          image.MetadataSize + image.RootFSSize,
		})
	}
	return result, total, nil
}

func nonEmptyStrings(value string) []string {
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	return []string{value}
}

type incusMetadataProperties struct {
	OS           string
	Release      string
	Variant      string
	Architecture string
	Type         string
}

func parseIncusMetadata(archive []byte) (incusMetadataProperties, error) {
	reader, err := xz.NewReader(bytes.NewReader(archive))
	if err != nil {
		return incusMetadataProperties{}, err
	}
	bounded := &incusCountHashReader{reader: io.LimitReader(reader, maxIncusMetadataSize+1), hash: sha256.New()}
	tarReader := tar.NewReader(bounded)
	var metadata []byte
	metadataFound := false
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return incusMetadataProperties{}, err
		}
		name := header.Name
		if strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || strings.Contains(name, "//") || len(name) > 1 && name[1] == ':' {
			return incusMetadataProperties{}, errors.New("metadata archive path is absolute or malformed")
		}
		for _, segment := range strings.Split(name, "/") {
			if segment == ".." {
				return incusMetadataProperties{}, errors.New("metadata archive path traverses its root")
			}
		}
		if header.Typeflag == tar.TypeSymlink || header.Typeflag == tar.TypeLink {
			link := header.Linkname
			if strings.ContainsAny(link, "\\\x00") || path.IsAbs(link) {
				return incusMetadataProperties{}, errors.New("metadata archive link is absolute or malformed")
			}
			for _, segment := range strings.Split(link, "/") {
				if segment == ".." {
					return incusMetadataProperties{}, errors.New("metadata archive link traverses its root")
				}
			}
		}
		if name == "metadata.yaml" && header.Typeflag == tar.TypeReg {
			if metadataFound {
				return incusMetadataProperties{}, errors.New("metadata yaml appears more than once")
			}
			metadataFound = true
			if header.Size < 0 || header.Size > 1<<20 {
				return incusMetadataProperties{}, errors.New("metadata yaml exceeds size limit")
			}
			metadata, err = io.ReadAll(io.LimitReader(tarReader, (1<<20)+1))
			if err != nil || len(metadata) > 1<<20 {
				return incusMetadataProperties{}, errors.New("metadata yaml is invalid")
			}
		}
	}
	if bounded.n > maxIncusMetadataSize {
		return incusMetadataProperties{}, errors.New("metadata archive exceeds decompressed size limit")
	}
	if len(metadata) == 0 {
		return incusMetadataProperties{}, errors.New("metadata yaml is missing")
	}
	var document struct {
		Architecture string            `yaml:"architecture"`
		Properties   map[string]string `yaml:"properties"`
		Type         string            `yaml:"type"`
	}
	if err := yaml.Unmarshal(metadata, &document); err != nil {
		return incusMetadataProperties{}, err
	}
	properties := incusMetadataProperties{
		OS:           document.Properties["os"],
		Release:      document.Properties["release"],
		Variant:      document.Properties["variant"],
		Architecture: document.Architecture,
		Type:         document.Type,
	}
	if properties.Architecture == "" {
		properties.Architecture = document.Properties["architecture"]
	}
	if properties.Type == "" {
		properties.Type = document.Properties["type"]
	}
	if properties.Type == "" || properties.Type == "container" {
		properties.Type = "container"
	} else if properties.Type == "virtual-machine" {
		properties.Type = "vm"
	} else if properties.Type != "vm" {
		return incusMetadataProperties{}, errors.New("unsupported Incus image type")
	}
	for _, value := range []string{properties.OS, properties.Release, properties.Variant, properties.Architecture} {
		if len(value) > 128 || strings.ContainsAny(value, "\x00\r\n") {
			return incusMetadataProperties{}, errors.New("metadata property is invalid")
		}
	}
	return properties, nil
}

func deleteUnreferencedIncusObjects(db *gorm.DB, store storage.Storage, image model.IncusImage) {
	if store == nil {
		return
	}
	for _, digest := range []string{image.MetadataDigest, image.RootFSDigest} {
		var count int64
		if db.Model(&model.IncusImage{}).Where("metadata_digest = ? OR root_fs_digest = ?", digest, digest).Count(&count).Error == nil && count == 0 {
			_ = store.Delete(incusStorageName, "pending", digest)
		}
	}
}

func combinedIncusFingerprint(store storage.Storage, metadataDigest, rootfsDigest string) (string, error) {
	combined := sha256.New()
	for _, digest := range []string{metadataDigest, rootfsDigest} {
		object, err := store.Get(incusStorageName, "pending", digest)
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(combined, object)
		closeErr := object.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
	}
	return hex.EncodeToString(combined.Sum(nil)), nil
}

func incusOperationStatus(value string) string {
	switch value {
	case "success":
		return "Success"
	case "failure":
		return "Failure"
	default:
		return "Running"
	}
}
