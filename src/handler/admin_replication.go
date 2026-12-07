package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

// AdminReplicationRulesAPI provides server-admin CRUD for registry replication rules.
func AdminReplicationRulesAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "Replication rules are unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			var rules []model.ReplicationRule
			if err := db.Order("name ASC").Find(&rules).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "REPLICATION_UNAVAILABLE", "Unable to load replication rules", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"rules": rules})
		case http.MethodPost:
			var rule model.ReplicationRule
			if !decodeReplicationRule(w, r, &rule, false) {
				return
			}
			if err := model.SaveReplicationRule(db, &rule); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Replication rule fields are invalid or the name is already used", nil)
				return
			}
			writeSuccess(w, r, http.StatusCreated, rule)
		case http.MethodPatch:
			id, ok := replicationRuleID(r)
			if !ok {
				writeError(w, r, http.StatusBadRequest, "INVALID_ID", "Replication rule ID is invalid", nil)
				return
			}
			var rule model.ReplicationRule
			if db.First(&rule, id).Error != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Replication rule does not exist", nil)
				return
			}
			if !decodeReplicationRule(w, r, &rule, true) {
				return
			}
			if err := model.SaveReplicationRule(db, &rule); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Replication rule fields are invalid or the name is already used", nil)
				return
			}
			if err := db.First(&rule, id).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "REPLICATION_UNAVAILABLE", "Unable to load the updated rule", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, rule)
		case http.MethodDelete:
			id, ok := replicationRuleID(r)
			if !ok {
				writeError(w, r, http.StatusBadRequest, "INVALID_ID", "Replication rule ID is invalid", nil)
				return
			}
			result := db.Delete(&model.ReplicationRule{}, id)
			if result.Error != nil {
				writeError(w, r, http.StatusInternalServerError, "REPLICATION_UNAVAILABLE", "Unable to delete replication rule", nil)
				return
			}
			if result.RowsAffected == 0 {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Replication rule does not exist", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
		default:
			methodNotAllowed(w, r, "GET, HEAD, POST, PATCH, DELETE")
		}
	}
}

// PromoteGlobalImage copies a public OCI repository into the global library namespace.
func PromoteGlobalImage(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		targetName := model.NormalizePublicName(chi.URLParam(r, "image"))
		if !model.ValidPublicName(targetName) || db == nil || store == nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Promotion target is invalid or unavailable", nil)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var input struct {
			Source string `json:"source"`
		}
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Promotion request is invalid", nil)
			return
		}
		registryName, repoRef, found := strings.Cut(strings.TrimSpace(input.Source), "/")
		repositoryName, requestedTag, tagged := strings.Cut(repoRef, ":")
		if !found || registryName == "" || repositoryName == "" {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Source must identify a public OCI repository", nil)
			return
		}
		if !tagged {
			repositoryName = repoRef
		}
		var sourceRegistry, destinationRegistry model.Registry
		var source model.Repository
		if db.Where("name = ? AND image_type = ?", registryName, model.ImageTypeOCI).First(&sourceRegistry).Error != nil || !registryPublic(sourceRegistry) || db.Where("registry_id = ? AND name = ?", sourceRegistry.ID, repositoryName).First(&source).Error != nil || !repositoryIsPublic(source) {
			writeError(w, r, http.StatusNotFound, "IMAGE_NOT_FOUND", "Public source image does not exist", nil)
			return
		}
		if db.Where("name = ? AND image_type = ? AND is_global = ?", "library", model.ImageTypeOCI, true).First(&destinationRegistry).Error != nil {
			writeError(w, r, http.StatusServiceUnavailable, "GLOBAL_REGISTRY_UNAVAILABLE", "Global registry is unavailable", nil)
			return
		}
		var existing model.Repository
		if err := db.Where("registry_id = ? AND name = ?", destinationRegistry.ID, targetName).First(&existing).Error; err == nil {
			writeError(w, r, http.StatusConflict, "IMAGE_EXISTS", "A global image with that name already exists", nil)
			return
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusInternalServerError, "PROMOTION_UNAVAILABLE", "Unable to inspect the global registry", nil)
			return
		}
		var tags []model.Tag
		tagQuery := db.Where("repository_id = ?", source.ID)
		if tagged {
			tagQuery = tagQuery.Where("name = ?", requestedTag)
		}
		if tagQuery.Order("name ASC").Find(&tags).Error != nil || len(tags) == 0 {
			writeError(w, r, http.StatusNotFound, "IMAGE_NOT_FOUND", "Source image has no matching tags", nil)
			return
		}
		var sourceBlobs []model.Blob
		if db.Where("registry_id = ? AND repository_id = ?", sourceRegistry.ID, source.ID).Find(&sourceBlobs).Error != nil {
			writeError(w, r, http.StatusInternalServerError, "PROMOTION_UNAVAILABLE", "Unable to load source image metadata", nil)
			return
		}
		type copyData struct {
			blob model.Blob
			data []byte
		}
		copied := make([]copyData, 0, len(sourceBlobs))
		for _, blob := range sourceBlobs {
			reader, err := store.Get(sourceRegistry.Name, source.Name, blob.Digest)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROMOTION_UNAVAILABLE", "Unable to read source image content", nil)
				return
			}
			data, readErr := io.ReadAll(io.LimitReader(reader, blob.Size+1))
			closeErr := reader.Close()
			if readErr != nil || closeErr != nil || int64(len(data)) != blob.Size {
				writeError(w, r, http.StatusServiceUnavailable, "PROMOTION_UNAVAILABLE", "Source image content failed verification", nil)
				return
			}
			digest, err := store.Put(destinationRegistry.Name, targetName, bytes.NewReader(data), int64(len(data)))
			if err != nil || digest != blob.Digest {
				writeError(w, r, http.StatusServiceUnavailable, "PROMOTION_UNAVAILABLE", "Unable to copy verified image content", nil)
				return
			}
			copied = append(copied, copyData{blob: blob, data: data})
		}
		target := model.Repository{RegistryID: destinationRegistry.ID, Name: targetName, Description: source.Description, Visibility: model.VisibilityPublic, IsPublic: true, EnableScanning: true, EnableSigning: source.EnableSigning}
		manifestIDs := map[uint]uint{}
		blobIDs := map[uint]uint{}
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&target).Error; err != nil {
				return err
			}
			for _, item := range copied {
				clone := item.blob
				clone.Base = model.Base{}
				clone.RegistryID, clone.RepositoryID = destinationRegistry.ID, target.ID
				if err := tx.Create(&clone).Error; err != nil {
					return err
				}
				blobIDs[item.blob.ID] = clone.ID
			}
			for _, sourceTag := range tags {
				newManifestID, ok := manifestIDs[sourceTag.ManifestID]
				if !ok {
					var manifest model.Manifest
					if err := tx.First(&manifest, sourceTag.ManifestID).Error; err != nil {
						return err
					}
					oldManifestID := manifest.ID
					manifest.Base = model.Base{}
					manifest.RepositoryID = target.ID
					if err := tx.Create(&manifest).Error; err != nil {
						return err
					}
					newManifestID = manifest.ID
					manifestIDs[oldManifestID] = newManifestID
					var layers []model.Layer
					if err := tx.Where("manifest_id = ?", oldManifestID).Order("layer_index ASC").Find(&layers).Error; err != nil {
						return err
					}
					for _, layer := range layers {
						layer.Base = model.Base{}
						layer.ManifestID, layer.BlobID = newManifestID, blobIDs[layer.BlobID]
						if layer.BlobID == 0 {
							return errors.New("source layer blob metadata is incomplete")
						}
						if err := tx.Create(&layer).Error; err != nil {
							return err
						}
					}
					for oldBlobID, newBlobID := range blobIDs {
						var linked int64
						if err := tx.Table("manifest_blobs").Where("manifest_id = ? AND blob_id = ?", oldManifestID, oldBlobID).Count(&linked).Error; err != nil {
							return err
						}
						if linked > 0 && tx.Exec("INSERT INTO manifest_blobs (manifest_id, blob_id) VALUES (?, ?)", newManifestID, newBlobID).Error != nil {
							return errors.New("unable to copy manifest blob references")
						}
					}
				}
				if err := tx.Create(&model.Tag{RepositoryID: target.ID, Name: sourceTag.Name, ManifestID: newManifestID, IsProtected: sourceTag.IsProtected}).Error; err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			for _, item := range copied {
				_ = store.Delete(destinationRegistry.Name, targetName, item.blob.Digest)
			}
			writeError(w, r, http.StatusConflict, "PROMOTION_FAILED", "Unable to promote source image", nil)
			return
		}
		var latest model.Tag
		if db.Where("repository_id = ?", target.ID).Order("name ASC").First(&latest).Error != nil {
			writeError(w, r, http.StatusCreated, "PROMOTION_PARTIAL", "Image was promoted but its digest could not be loaded", nil)
			return
		}
		var manifest model.Manifest
		if db.First(&manifest, latest.ManifestID).Error != nil {
			writeError(w, r, http.StatusCreated, "PROMOTION_PARTIAL", "Image was promoted but its digest could not be loaded", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"reference": "library/" + target.Name, "digest": manifest.Digest})
	}
}

func replicationRuleID(r *http.Request) (uint, bool) {
	value := chi.URLParam(r, "id")
	parsed, err := strconv.ParseUint(value, 10, 32)
	return uint(parsed), err == nil && parsed > 0
}

func decodeReplicationRule(w http.ResponseWriter, r *http.Request, rule *model.ReplicationRule, patch bool) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if patch {
		var fields map[string]json.RawMessage
		if decoder.Decode(&fields) != nil || decoder.Decode(new(any)) != io.EOF || len(fields) == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Replication rule request is invalid", nil)
			return false
		}
		for name, value := range fields {
			switch name {
			case "name":
				if json.Unmarshal(value, &rule.Name) != nil {
					return invalidReplicationRule(w, r)
				}
			case "source":
				if json.Unmarshal(value, &rule.Source) != nil {
					return invalidReplicationRule(w, r)
				}
			case "destination":
				if json.Unmarshal(value, &rule.Destination) != nil {
					return invalidReplicationRule(w, r)
				}
			case "filter_pattern":
				if json.Unmarshal(value, &rule.FilterPattern) != nil {
					return invalidReplicationRule(w, r)
				}
			case "trigger":
				if json.Unmarshal(value, &rule.Trigger) != nil {
					return invalidReplicationRule(w, r)
				}
			case "enabled":
				if json.Unmarshal(value, &rule.Enabled) != nil {
					return invalidReplicationRule(w, r)
				}
			default:
				writeError(w, r, http.StatusBadRequest, "INVALID_FIELD", "Replication rule field is not supported", nil)
				return false
			}
		}
	} else if decoder.Decode(rule) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Replication rule request is invalid", nil)
		return false
	}
	if !rule.Validate() {
		return invalidReplicationRule(w, r)
	}
	return true
}

func invalidReplicationRule(w http.ResponseWriter, r *http.Request) bool {
	writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Replication rule fields are invalid", nil)
	return false
}
