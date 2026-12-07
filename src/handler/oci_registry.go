package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	maxManifestSize = 4 << 20
	maxBlobSize     = 100 << 20
)

type ociError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func RegistryVersion(version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = fmt.Fprintf(w, "{\"name\":\"casreg\",\"version\":%q}\n", version)
		}
	}
}

func GetManifest(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, repository, allowed := readableRepository(db, r)
		if !allowed {
			writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository does not exist")
			return
		}
		reference := chi.URLParam(r, "reference")
		var manifest model.Manifest
		var tagID uint
		if strings.HasPrefix(reference, "sha256:") {
			if err := db.Where("repository_id = ? AND digest = ?", repository.ID, reference).First(&manifest).Error; err != nil {
				writeOCIError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest does not exist")
				return
			}
		} else {
			var tag model.Tag
			if err := db.Where("repository_id = ? AND name = ?", repository.ID, reference).First(&tag).Error; err != nil || db.First(&manifest, tag.ManifestID).Error != nil {
				writeOCIError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest does not exist")
				return
			}
			tagID = tag.ID
		}
		data := manifest.ManifestData
		if len(data) == 0 {
			stored, err := readStoredBlob(store, registryRouteName(r), repository.Name, manifest.Digest)
			if err != nil {
				writeOCIError(w, http.StatusServiceUnavailable, "UNKNOWN", "manifest storage is unavailable")
				return
			}
			data = stored
		}
		if r.Method == http.MethodGet {
			if err := model.RecordOCIPull(db, repository.ID, tagID, time.Now().UTC()); err != nil {
				writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record image pull")
				return
			}
		}
		w.Header().Set("Content-Type", manifest.MediaType)
		w.Header().Set("Docker-Content-Digest", manifest.Digest)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	}
}

func PutManifest(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		if !exists {
			writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository does not exist")
			return
		}
		if !registryOwner(db, registry, middleware.GetUserFromContext(r.Context())) {
			writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "repository write permission is required")
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxManifestSize))
		if err != nil || len(data) == 0 {
			writeOCIError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest body is invalid or too large")
			return
		}
		var parsed struct {
			SchemaVersion int    `json:"schemaVersion"`
			MediaType     string `json:"mediaType"`
			Config        *struct {
				MediaType string `json:"mediaType"`
				Digest    string `json:"digest"`
				Size      int64  `json:"size"`
			} `json:"config"`
			Layers []struct {
				Digest string `json:"digest"`
				Size   int64  `json:"size"`
			} `json:"layers"`
			Manifests []struct {
				Digest string `json:"digest"`
				Size   int64  `json:"size"`
			} `json:"manifests"`
		}
		if json.Unmarshal(data, &parsed) != nil || parsed.SchemaVersion != 2 || !validManifestReferences(parsed.Config, parsed.Layers, parsed.Manifests) {
			writeOCIError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest schema or digest references are invalid")
			return
		}
		references := make(map[string]int64)
		if parsed.Config != nil {
			references[parsed.Config.Digest] = parsed.Config.Size
		}
		for _, layer := range parsed.Layers {
			references[layer.Digest] = layer.Size
		}
		for _, child := range parsed.Manifests {
			references[child.Digest] = child.Size
		}
		for digest := range references {
			present, err := store.Exists(registry.Name, repository.Name, digest)
			if err != nil || !present {
				writeOCIError(w, http.StatusBadRequest, "BLOB_UNKNOWN", "manifest references a blob that is not uploaded")
				return
			}
		}
		digest := digestBytes(data)
		storedDigest, err := store.Put(registry.Name, repository.Name, bytes.NewReader(data), int64(len(data)))
		if err != nil || storedDigest != digest {
			writeOCIError(w, http.StatusServiceUnavailable, "UNKNOWN", "unable to store manifest")
			return
		}
		mediaType := parsed.MediaType
		if mediaType == "" {
			mediaType = r.Header.Get("Content-Type")
		}
		manifest := model.Manifest{RepositoryID: repository.ID, Digest: digest, SchemaVersion: parsed.SchemaVersion, MediaType: mediaType, ManifestData: data}
		if parsed.Config != nil {
			manifest.ConfigDigest = parsed.Config.Digest
			manifest.ConfigMediaType = parsed.Config.MediaType
			manifest.ConfigSize = parsed.Config.Size
			manifest.TotalSize += parsed.Config.Size
		}
		for _, layer := range parsed.Layers {
			manifest.TotalSize += layer.Size
		}
		var previous model.Manifest
		previousErr := db.Where("repository_id = ? AND digest = ?", repository.ID, digest).First(&previous).Error
		isNewManifest := errors.Is(previousErr, gorm.ErrRecordNotFound)
		if previousErr != nil && !isNewManifest {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to read manifest metadata")
			return
		}
		if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "repository_id"}, {Name: "digest"}}, DoUpdates: clause.AssignmentColumns([]string{"media_type", "manifest_data", "total_size", "updated_at"})}).Create(&manifest).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record manifest")
			return
		}
		if err := db.Where("repository_id = ? AND digest = ?", repository.ID, digest).First(&manifest).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to read stored manifest")
			return
		}
		if !strings.HasPrefix(chi.URLParam(r, "reference"), "sha256:") {
			var tag model.Tag
			err := db.Where("repository_id = ? AND name = ?", repository.ID, chi.URLParam(r, "reference")).First(&tag).Error
			if err == nil && tag.IsProtected {
				writeOCIError(w, http.StatusConflict, "TAG_INVALID", "tag is protected")
				return
			}
			if err == gorm.ErrRecordNotFound {
				tag = model.Tag{RepositoryID: repository.ID, Name: chi.URLParam(r, "reference")}
			}
			tag.ManifestID = manifest.ID
			if err := db.Save(&tag).Error; err != nil {
				writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to update tag")
				return
			}
		}
		if isNewManifest {
			for digest, size := range references {
				var blob model.Blob
				err := db.Where("registry_id = ? AND repository_id = ? AND digest = ?", registry.ID, repository.ID, digest).First(&blob).Error
				if errors.Is(err, gorm.ErrRecordNotFound) {
					blob = model.Blob{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: digest, MediaType: "application/octet-stream", Size: size, StoragePath: digest, RefCount: 1}
					if err := db.Create(&blob).Error; err != nil {
						writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record manifest blob reference")
						return
					}
				} else if err != nil || db.Model(&blob).UpdateColumn("ref_count", gorm.Expr("ref_count + 1")).Error != nil {
					writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to update manifest blob reference")
					return
				}
			}
		}
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("Location", r.URL.Path)
		w.WriteHeader(http.StatusCreated)
	}
}

func DeleteManifest(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		if !exists {
			writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository does not exist")
			return
		}
		if !registryOwner(db, registry, middleware.GetUserFromContext(r.Context())) {
			writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "repository write permission is required")
			return
		}
		reference := chi.URLParam(r, "reference")
		if !strings.HasPrefix(reference, "sha256:") {
			var tag model.Tag
			if err := db.Where("repository_id = ? AND name = ?", repository.ID, reference).First(&tag).Error; err != nil {
				writeOCIError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "tag does not exist")
				return
			}
			if tag.IsProtected {
				writeOCIError(w, http.StatusConflict, "TAG_INVALID", "tag is protected")
				return
			}
			if err := db.Delete(&tag).Error; err != nil {
				writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to delete tag")
				return
			}
		} else {
			if store == nil {
				writeOCIError(w, http.StatusServiceUnavailable, "UNKNOWN", "storage backend is unavailable")
				return
			}
			err := db.Transaction(func(tx *gorm.DB) error {
				var manifest model.Manifest
				if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("repository_id = ? AND digest = ?", repository.ID, reference).First(&manifest).Error; err != nil {
					return err
				}
				if err := tx.Model(&manifest).UpdateColumn("updated_at", gorm.Expr("updated_at")).Error; err != nil {
					return err
				}
				var references int64
				if err := tx.Model(&model.Tag{}).Where("manifest_id = ?", manifest.ID).Count(&references).Error; err != nil {
					return err
				}
				if references > 0 {
					return errManifestReferenced
				}
				var parsed struct {
					Config *struct {
						Digest string `json:"digest"`
					} `json:"config"`
					Layers []struct {
						Digest string `json:"digest"`
					} `json:"layers"`
					Manifests []struct {
						Digest string `json:"digest"`
					} `json:"manifests"`
				}
				if err := json.Unmarshal(manifest.ManifestData, &parsed); err != nil {
					return fmt.Errorf("decode manifest references: %w", err)
				}
				digests := make(map[string]struct{})
				if parsed.Config != nil {
					digests[parsed.Config.Digest] = struct{}{}
				}
				for _, descriptor := range parsed.Layers {
					digests[descriptor.Digest] = struct{}{}
				}
				for _, descriptor := range parsed.Manifests {
					digests[descriptor.Digest] = struct{}{}
				}
				for blobDigest := range digests {
					result := tx.Model(&model.Blob{}).Where("registry_id = ? AND repository_id = ? AND digest = ? AND ref_count > 0", registry.ID, repository.ID, blobDigest).UpdateColumn("ref_count", gorm.Expr("ref_count - 1"))
					if result.Error != nil {
						return result.Error
					}
					if result.RowsAffected != 1 {
						return gorm.ErrRecordNotFound
					}
				}
				if err := store.Delete(registry.Name, repository.Name, reference); err != nil {
					return fmt.Errorf("delete stored manifest: %w", err)
				}
				if err := tx.Where("manifest_id = ?", manifest.ID).Delete(&model.Layer{}).Error; err != nil {
					return err
				}
				if err := tx.Exec("DELETE FROM manifest_blobs WHERE manifest_id = ?", manifest.ID).Error; err != nil {
					return err
				}
				return tx.Delete(&manifest).Error
			})
			if errors.Is(err, gorm.ErrRecordNotFound) {
				writeOCIError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest does not exist")
				return
			}
			if errors.Is(err, errManifestReferenced) {
				writeOCIError(w, http.StatusConflict, "MANIFEST_REFERENCED", "manifest is still referenced by a tag")
				return
			}
			if err != nil {
				writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to delete manifest")
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
	}
}

var errManifestReferenced = errors.New("manifest is still referenced by a tag")

func GetBlob(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, repository, allowed := readableRepository(db, r)
		digest := chi.URLParam(r, "digest")
		if !allowed || !isSHA256Digest(digest) {
			writeOCIError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob does not exist")
			return
		}
		data, err := readStoredBlob(store, registryRouteName(r), repository.Name, digest)
		if err != nil || digestBytes(data) != digest {
			writeOCIError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob does not exist")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	}
}

func DeleteBlob(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		digest := chi.URLParam(r, "digest")
		if !exists || !isSHA256Digest(digest) {
			writeOCIError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob does not exist")
			return
		}
		if !registryOwner(db, registry, middleware.GetUserFromContext(r.Context())) {
			writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "repository write permission is required")
			return
		}
		var blob model.Blob
		if err := db.Where("registry_id = ? AND repository_id = ? AND digest = ?", registry.ID, repository.ID, digest).First(&blob).Error; err != nil {
			writeOCIError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob does not exist")
			return
		}
		if blob.RefCount > 0 {
			writeOCIError(w, http.StatusConflict, "BLOB_UPLOAD_INVALID", "blob is still referenced")
			return
		}
		if err := store.Delete(registry.Name, repository.Name, digest); err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to delete blob")
			return
		}
		if err := db.Delete(&blob).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to delete blob metadata")
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
}

func StartBlobUpload(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		user := middleware.GetUserFromContext(r.Context())
		if !exists {
			writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository does not exist")
			return
		}
		if !registryOwner(db, registry, user) {
			writeOCIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "repository write permission is required")
			return
		}
		id := uuid.NewString()
		upload := model.BlobUpload{UUID: id, RegistryID: registry.ID, RepositoryID: repository.ID, UserID: user.ID, Data: []byte{}}
		if err := db.Create(&upload).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to start blob upload")
			return
		}
		location := r.URL.Path + "/" + id
		w.Header().Set("Location", location)
		w.Header().Set("Docker-Upload-UUID", id)
		w.Header().Set("Range", "0-0")
		w.WriteHeader(http.StatusAccepted)
	}
}

func GetBlobUploadStatus(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		upload, ok := loadBlobUpload(db, r)
		if !ok {
			writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload does not exist")
			return
		}
		if !uploadOwner(upload, middleware.GetUserFromContext(r.Context())) {
			writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload does not exist")
			return
		}
		setUploadHeaders(w, r, upload)
		w.WriteHeader(http.StatusNoContent)
	}
}

func UploadBlobChunk(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		upload, ok := loadBlobUpload(db, r)
		if !ok || !uploadOwner(upload, middleware.GetUserFromContext(r.Context())) {
			writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload does not exist")
			return
		}
		chunk, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBlobSize))
		if err != nil || len(upload.Data)+len(chunk) > maxBlobSize {
			writeOCIError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "blob upload exceeds the configured limit")
			return
		}
		if len(chunk) == 0 {
			writeOCIError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "upload chunk is empty")
			return
		}
		if err := db.Model(&upload).Update("data", append(upload.Data, chunk...)).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to append upload chunk")
			return
		}
		upload.Data = append(upload.Data, chunk...)
		setUploadHeaders(w, r, upload)
		w.WriteHeader(http.StatusAccepted)
	}
}

func CompleteBlobUpload(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registry, repository, exists := findRepository(db, r)
		upload, ok := loadBlobUpload(db, r)
		user := middleware.GetUserFromContext(r.Context())
		if !exists || !ok || upload.RegistryID != registry.ID || upload.RepositoryID != repository.ID || !uploadOwner(upload, user) {
			writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload does not exist")
			return
		}
		chunk, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBlobSize))
		if err != nil || len(upload.Data)+len(chunk) > maxBlobSize {
			writeOCIError(w, http.StatusRequestEntityTooLarge, "BLOB_UPLOAD_INVALID", "blob upload exceeds the configured limit")
			return
		}
		data := append(upload.Data, chunk...)
		declared := r.URL.Query().Get("digest")
		if !isSHA256Digest(declared) || digestBytes(data) != declared {
			writeOCIError(w, http.StatusBadRequest, "DIGEST_INVALID", "uploaded blob digest does not match")
			return
		}
		stored, err := store.Put(registry.Name, repository.Name, bytes.NewReader(data), int64(len(data)))
		if err != nil || stored != declared {
			writeOCIError(w, http.StatusServiceUnavailable, "UNKNOWN", "unable to store uploaded blob")
			return
		}
		blob := model.Blob{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: declared, MediaType: "application/octet-stream", Size: int64(len(data)), StoragePath: declared, RefCount: 0}
		if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "registry_id"}, {Name: "repository_id"}, {Name: "digest"}}, DoUpdates: clause.AssignmentColumns([]string{"size", "storage_path", "updated_at"})}).Create(&blob).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record uploaded blob")
			return
		}
		if err := db.Delete(&upload).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to finish blob upload")
			return
		}
		location := strings.TrimSuffix(r.URL.Path, "/"+upload.UUID)
		w.Header().Set("Location", location+"/"+declared)
		w.Header().Set("Docker-Content-Digest", declared)
		w.Header().Set("Docker-Upload-UUID", upload.UUID)
		w.WriteHeader(http.StatusCreated)
	}
}

func CancelBlobUpload(db *gorm.DB, _ storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		upload, ok := loadBlobUpload(db, r)
		if !ok || !uploadOwner(upload, middleware.GetUserFromContext(r.Context())) {
			writeOCIError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload does not exist")
			return
		}
		if err := db.Delete(&upload).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to cancel upload")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func ListTagsV2(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, repository, allowed := readableRepository(db, r)
		if !allowed {
			writeOCIError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository does not exist")
			return
		}
		var tags []model.Tag
		if err := db.Where("repository_id = ?", repository.ID).Order("name ASC").Find(&tags).Error; err != nil {
			writeOCIError(w, http.StatusInternalServerError, "UNKNOWN", "unable to list repository tags")
			return
		}
		names := make([]string, 0, len(tags))
		for _, tag := range tags {
			names = append(names, tag.Name)
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"name": repository.Name, "tags": names})
	}
}

func validManifestReferences(config *struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}, layers, manifests []struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
},
) bool {
	if config == nil && len(manifests) == 0 {
		return false
	}
	if config != nil && !isSHA256Digest(config.Digest) {
		return false
	}
	for _, descriptor := range layers {
		if !isSHA256Digest(descriptor.Digest) || descriptor.Size < 0 {
			return false
		}
	}
	for _, descriptor := range manifests {
		if !isSHA256Digest(descriptor.Digest) || descriptor.Size < 0 {
			return false
		}
	}
	return true
}

func readStoredBlob(store storage.Storage, registry, repository, digest string) ([]byte, error) {
	if store == nil {
		return nil, errors.New("storage backend is unavailable")
	}
	reader, err := store.Get(registry, repository, digest)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, maxBlobSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBlobSize {
		return nil, errors.New("blob exceeds maximum size")
	}
	return data, nil
}

func digestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func isSHA256Digest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != 71 {
		return false
	}
	_, err := hex.DecodeString(value[7:])
	return err == nil
}

func writeOCIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []ociError{{Code: code, Message: message}}})
}

func loadBlobUpload(db *gorm.DB, r *http.Request) (model.BlobUpload, bool) {
	var upload model.BlobUpload
	if err := db.Where("uuid = ?", chi.URLParam(r, "uuid")).First(&upload).Error; err != nil {
		return model.BlobUpload{}, false
	}
	return upload, true
}

func uploadOwner(upload model.BlobUpload, user *model.User) bool {
	return user != nil && (user.IsAdmin() || upload.UserID == user.ID)
}

func setUploadHeaders(w http.ResponseWriter, r *http.Request, upload model.BlobUpload) {
	w.Header().Set("Location", r.URL.Path)
	w.Header().Set("Docker-Upload-UUID", upload.UUID)
	if len(upload.Data) == 0 {
		w.Header().Set("Range", "0-0")
	} else {
		w.Header().Set("Range", fmt.Sprintf("0-%d", len(upload.Data)-1))
	}
}
