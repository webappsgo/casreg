package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const ociIndexMediaType = "application/vnd.oci.image.index.v1+json"

var platformValuePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type manifestIndexDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant,omitempty"`
	} `json:"platform"`
}

// CreateManifestIndex assembles existing, single-platform manifests in one repository.
func CreateManifestIndex(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil || store == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Image storage is unavailable", nil)
			return
		}
		var request struct {
			DestinationRegistry   string   `json:"destination_registry"`
			DestinationRepository string   `json:"destination_repository"`
			Manifests             []string `json:"manifests"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Manifest index request is invalid", nil)
			return
		}
		request.DestinationRegistry = strings.TrimSpace(request.DestinationRegistry)
		request.DestinationRepository = strings.TrimSpace(request.DestinationRepository)
		if request.DestinationRegistry == "" || request.DestinationRepository == "" || len(request.Manifests) < 2 || len(request.Manifests) > 128 {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Destination and at least two manifest references are required", nil)
			return
		}
		var registry model.Registry
		if err := db.Where("name = ?", request.DestinationRegistry).First(&registry).Error; err != nil || registry.ImageType != model.ImageTypeOCI {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Destination repository does not exist", nil)
			return
		}
		if !registryOwner(db, registry, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Destination repository write permission is required", nil)
			return
		}
		var repository model.Repository
		if err := db.Where("registry_id = ? AND name = ?", registry.ID, request.DestinationRepository).First(&repository).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "REPOSITORY_NOT_FOUND", "Destination repository does not exist", nil)
			return
		}
		descriptors, childRows, totalSize, err := loadIndexChildren(db, store, registry, repository, request.Manifests)
		if err != nil {
			status, code, message := http.StatusUnprocessableEntity, "INVALID_MANIFEST_REFERENCE", "A referenced manifest is invalid for an image index"
			if errors.Is(err, errManifestIndexDuplicate) {
				status, code, message = http.StatusBadRequest, "DUPLICATE_PLATFORM", "Manifest references contain duplicate digests or platforms"
			} else if errors.Is(err, gorm.ErrRecordNotFound) {
				status, code, message = http.StatusNotFound, "MANIFEST_NOT_FOUND", "A referenced manifest does not exist in the destination repository"
			} else if errors.Is(err, errManifestIndexStorage) {
				status, code, message = http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "A referenced manifest could not be read"
			}
			writeError(w, r, status, code, message, nil)
			return
		}
		index := struct {
			SchemaVersion int                       `json:"schemaVersion"`
			MediaType     string                    `json:"mediaType"`
			Manifests     []manifestIndexDescriptor `json:"manifests"`
		}{SchemaVersion: 2, MediaType: ociIndexMediaType, Manifests: descriptors}
		data, err := json.Marshal(index)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to encode manifest index", nil)
			return
		}
		digest := digestBytes(data)
		storedDigest, err := store.Put(registry.Name, repository.Name, bytes.NewReader(data), int64(len(data)))
		if err != nil || storedDigest != digest {
			writeError(w, r, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "Unable to store manifest index", nil)
			return
		}
		indexRow := model.Manifest{RepositoryID: repository.ID, Digest: digest, SchemaVersion: 2, MediaType: ociIndexMediaType, TotalSize: totalSize, ManifestData: data}
		err = db.Transaction(func(tx *gorm.DB) error {
			var previous model.Manifest
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("repository_id = ? AND digest = ?", repository.ID, digest).First(&previous).Error; err == nil {
				if !bytes.Equal(previous.ManifestData, data) {
					return errManifestIndexDigestCollision
				}
				indexRow = previous
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			if indexRow.ID == 0 {
				if err := tx.Create(&indexRow).Error; err != nil {
					return err
				}
				for i, child := range childRows {
					var blob model.Blob
					err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("registry_id = ? AND repository_id = ? AND digest = ?", registry.ID, repository.ID, child.Digest).First(&blob).Error
					if errors.Is(err, gorm.ErrRecordNotFound) {
						blob = model.Blob{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: child.Digest, MediaType: child.MediaType, Size: descriptors[i].Size, StoragePath: child.Digest, RefCount: 1}
						if err := tx.Create(&blob).Error; err != nil {
							return err
						}
					} else if err != nil {
						return err
					} else if err := tx.Model(&blob).UpdateColumn("ref_count", gorm.Expr("ref_count + 1")).Error; err != nil {
						return err
					}
				}
			}
			return nil
		})
		if errors.Is(err, errManifestIndexDigestCollision) {
			writeError(w, r, http.StatusConflict, "DIGEST_CONFLICT", "Manifest index digest is already associated with different content", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to persist manifest index metadata", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"digest": digest, "media_type": ociIndexMediaType})
	}
}

type indexChild struct {
	Digest    string
	MediaType string
	Data      []byte
	Platform  string
}

var (
	errManifestIndexDuplicate       = errors.New("duplicate manifest index descriptor")
	errManifestIndexStorage         = errors.New("manifest index source storage failure")
	errManifestIndexDigestCollision = errors.New("manifest index digest collision")
)

func loadIndexChildren(db *gorm.DB, store storage.Storage, registry model.Registry, repository model.Repository, digests []string) ([]manifestIndexDescriptor, []indexChild, int64, error) {
	seenDigest, seenPlatform := map[string]struct{}{}, map[string]struct{}{}
	descriptors := make([]manifestIndexDescriptor, 0, len(digests))
	children := make([]indexChild, 0, len(digests))
	var total int64
	for _, digest := range digests {
		if !isSHA256Digest(digest) {
			return nil, nil, 0, fmt.Errorf("invalid digest")
		}
		if _, duplicate := seenDigest[digest]; duplicate {
			return nil, nil, 0, errManifestIndexDuplicate
		}
		seenDigest[digest] = struct{}{}
		var manifest model.Manifest
		if err := db.Where("repository_id = ? AND digest = ?", repository.ID, digest).First(&manifest).Error; err != nil {
			return nil, nil, 0, gorm.ErrRecordNotFound
		}
		data := manifest.ManifestData
		if len(data) == 0 {
			var err error
			data, err = readStoredBlob(store, registry.Name, repository.Name, manifest.Digest)
			if err != nil {
				return nil, nil, 0, errManifestIndexStorage
			}
		}
		if digestBytes(data) != manifest.Digest {
			return nil, nil, 0, errors.New("manifest digest does not match content")
		}
		var imageManifest struct {
			SchemaVersion int    `json:"schemaVersion"`
			MediaType     string `json:"mediaType"`
			Config        *struct {
				MediaType string `json:"mediaType"`
				Digest    string `json:"digest"`
				Size      int64  `json:"size"`
			} `json:"config"`
			Manifests []json.RawMessage `json:"manifests"`
		}
		if manifest.SchemaVersion != 2 || json.Unmarshal(data, &imageManifest) != nil || imageManifest.SchemaVersion != 2 || imageManifest.Config == nil || len(imageManifest.Manifests) != 0 || !isSHA256Digest(imageManifest.Config.Digest) || imageManifest.Config.Size <= 0 {
			return nil, nil, 0, errors.New("referenced manifest is not a single image manifest")
		}
		mediaType := manifest.MediaType
		if mediaType == "" {
			mediaType = imageManifest.MediaType
		}
		if mediaType != "application/vnd.oci.image.manifest.v1+json" && mediaType != "application/vnd.docker.distribution.manifest.v2+json" {
			return nil, nil, 0, errors.New("referenced manifest media type is unsupported")
		}
		configData, err := readStoredBlob(store, registry.Name, repository.Name, imageManifest.Config.Digest)
		if err != nil {
			return nil, nil, 0, errManifestIndexStorage
		}
		if int64(len(configData)) != imageManifest.Config.Size || digestBytes(configData) != imageManifest.Config.Digest {
			return nil, nil, 0, errors.New("image config descriptor does not match stored content")
		}
		var platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
		}
		if json.Unmarshal(configData, &platform) != nil || !platformValuePattern.MatchString(platform.OS) || !platformValuePattern.MatchString(platform.Architecture) || platform.Variant != "" && !platformValuePattern.MatchString(platform.Variant) || strings.EqualFold(platform.OS, "unknown") || strings.EqualFold(platform.Architecture, "unknown") {
			return nil, nil, 0, errors.New("image platform descriptor is invalid")
		}
		platformKey := strings.ToLower(platform.OS + "/" + platform.Architecture + "/" + platform.Variant)
		if _, duplicate := seenPlatform[platformKey]; duplicate {
			return nil, nil, 0, errManifestIndexDuplicate
		}
		seenPlatform[platformKey] = struct{}{}
		descriptor := manifestIndexDescriptor{MediaType: mediaType, Digest: manifest.Digest, Size: int64(len(data))}
		descriptor.Platform.OS, descriptor.Platform.Architecture, descriptor.Platform.Variant = platform.OS, platform.Architecture, platform.Variant
		descriptors = append(descriptors, descriptor)
		children = append(children, indexChild{Digest: manifest.Digest, MediaType: mediaType, Data: data, Platform: platformKey})
		total += manifest.TotalSize
	}
	return descriptors, children, total, nil
}
