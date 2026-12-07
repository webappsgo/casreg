package handler

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const storageGCConfirmation = "GARBAGE COLLECT"

var errStorageConfirmPassword = errors.New("confirmation password does not match")

type storageUsage struct {
	RegistryID       uint   `json:"registry_id"`
	Registry         string `json:"registry"`
	OwnerType        string `json:"owner_type"`
	OwnerID          uint   `json:"owner_id"`
	OwnerName        string `json:"owner_name"`
	BlobCount        int64  `json:"blob_count"`
	BlobBytes        int64  `json:"blob_bytes"`
	TotalBytes       int64  `json:"total_bytes"`
	IncusImageCount  int64  `json:"incus_image_count"`
	IncusImageBytes  int64  `json:"incus_image_bytes"`
	ReclaimableBlobs int64  `json:"reclaimable_blobs"`
	ReclaimableBytes int64  `json:"reclaimable_bytes"`
}

type storageOwnerUsage struct {
	OwnerID          uint   `json:"owner_id"`
	OwnerName        string `json:"owner_name"`
	BlobCount        int64  `json:"blob_count"`
	BlobBytes        int64  `json:"blob_bytes"`
	TotalBytes       int64  `json:"total_bytes"`
	IncusImageCount  int64  `json:"incus_image_count"`
	IncusImageBytes  int64  `json:"incus_image_bytes"`
	ReclaimableBlobs int64  `json:"reclaimable_blobs"`
	ReclaimableBytes int64  `json:"reclaimable_bytes"`
}

type storageBlobView struct {
	ID         uint      `json:"id"`
	Registry   string    `json:"registry"`
	Repository string    `json:"repository"`
	Digest     string    `json:"digest"`
	Size       int64     `json:"size"`
	CreatedAt  time.Time `json:"created_at"`
}

type storageBlobAggregate struct {
	RegistryID       uint  `json:"registry_id"`
	BlobCount        int64 `json:"blob_count"`
	BlobBytes        int64 `json:"blob_bytes"`
	ReclaimableBlobs int64 `json:"reclaimable_blobs"`
	ReclaimableBytes int64 `json:"reclaimable_bytes"`
}

type storageIncusAggregate struct {
	RegistryID uint  `json:"registry_id"`
	ImageCount int64 `json:"image_count"`
	ImageBytes int64 `json:"image_bytes"`
}

type storageOverview struct {
	TotalBytes       int64                            `json:"total_bytes"`
	BlobCount        int64                            `json:"blob_count"`
	ReclaimableBytes int64                            `json:"reclaimable_bytes"`
	ReclaimableBlobs int64                            `json:"reclaimable_blobs"`
	ByRegistry       []storageUsage                   `json:"by_registry"`
	ByUser           []storageOwnerUsage              `json:"by_user"`
	ByOrganization   []storageOwnerUsage              `json:"by_organization"`
	Reclaimable      []storageBlobView                `json:"reclaimable"`
	NextAfterID      uint                             `json:"next_after_id,omitempty"`
	Operations       []model.StorageGarbageCollection `json:"garbage_collections"`
	TOTPEnabled      bool                             `json:"-"`
}

// AdminStorageAPI reports cataloged storage totals and reclaimable blobs.
func AdminStorageAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireStorageAdmin(w, r) {
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		overview, err := loadStorageOverview(db, r.URL.Query().Get("after_id"), r.URL.Query().Get("limit"))
		if err != nil {
			if strings.HasPrefix(err.Error(), "invalid storage query:") {
				writeError(w, r, http.StatusBadRequest, "INVALID_QUERY", strings.TrimPrefix(err.Error(), "invalid storage query: "), nil)
				return
			}
			writeError(w, r, http.StatusInternalServerError, "STORAGE_UNAVAILABLE", "Storage totals are unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, overview)
	}
}

// AdminStorageGarbageCollectionAPI queues cleanup after fresh admin authentication.
func AdminStorageGarbageCollectionAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireStorageAdmin(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		var input storageGCRequest
		if err := decodeStorageGCRequest(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Garbage collection request is invalid", nil)
			return
		}
		if err := validateStorageGCRequest(input); err != nil {
			if errors.Is(err, errStorageConfirmPassword) {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Password confirmation does not match", nil)
			} else {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Fresh password and typed confirmation are required", nil)
			}
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		operation, err := queueStorageGarbageCollection(db, admin, input, r)
		if err != nil {
			writeStorageGCError(w, r, err)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]any{"id": operation.ID, "status": operation.Status})
	}
}

type storageGCRequest struct {
	CurrentPassword string `json:"current_password"`
	ConfirmPassword string `json:"confirm_password,omitempty"`
	Confirm         string `json:"confirm"`
	TOTPCode        string `json:"totp_code,omitempty"`
	RecoveryKey     string `json:"recovery_key,omitempty"`
}

func decodeStorageGCRequest(w http.ResponseWriter, r *http.Request, input *storageGCRequest) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("request contains trailing data")
	}
	return nil
}

func validateStorageGCRequest(input storageGCRequest) error {
	if len(input.CurrentPassword) > 1024 || len(input.ConfirmPassword) > 1024 || len(input.TOTPCode) > 64 || len(input.RecoveryKey) > 128 {
		return errors.New("request field is too long")
	}
	if input.ConfirmPassword != "" && input.ConfirmPassword != input.CurrentPassword {
		return errStorageConfirmPassword
	}
	if input.CurrentPassword == "" || input.Confirm != storageGCConfirmation {
		return errors.New("fresh password and typed confirmation are required")
	}
	return nil
}

func queueStorageGarbageCollection(db *gorm.DB, admin *model.ServerAdmin, input storageGCRequest, r *http.Request) (model.StorageGarbageCollection, error) {
	var operation model.StorageGarbageCollection
	if db == nil || admin == nil {
		return operation, errors.New("unauthorized")
	}
	operation = model.StorageGarbageCollection{ID: uuid.NewString(), RequestedBy: admin.ID, Status: "queued"}
	if err := db.Transaction(func(tx *gorm.DB) error {
		var current model.ServerAdmin
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, admin.ID).Error; err != nil || !current.IsActive || current.CheckPassword(input.CurrentPassword) != nil {
			return errors.New("reauthentication")
		}
		if !validAdminStorageSecondFactor(tx, current.ID, input.TOTPCode, input.RecoveryKey) {
			return errors.New("second factor")
		}
		operation.RequestedBy = current.ID
		if err := tx.Create(&operation).Error; err != nil {
			return err
		}
		audit := model.AuditLog{ActorKind: "server_admin", ActorID: current.ID, Action: "storage.garbage_collection_queued", EntityType: model.AuditEntitySystem, EntityName: operation.ID, Description: "Manual storage garbage collection queued", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, StatusCode: http.StatusAccepted, Severity: model.AuditSeverityWarning, Category: model.AuditCategorySystem}
		return tx.Create(&audit).Error
	}); err != nil {
		if err.Error() == "reauthentication" || err.Error() == "second factor" {
			return model.StorageGarbageCollection{}, err
		}
		return model.StorageGarbageCollection{}, err
	}
	return operation, nil
}

func validAdminStorageSecondFactor(db *gorm.DB, adminID uint, totpCode, recoveryKey string) bool {
	enabled, err := model.HasEnabledTOTP(db, "server_admin", adminID)
	if err != nil {
		return false
	}
	if !enabled {
		return totpCode == "" && recoveryKey == ""
	}
	if (totpCode == "") == (recoveryKey == "") {
		return false
	}
	if totpCode != "" {
		return model.VerifyTOTPSecret(db, "server_admin", adminID, strings.TrimSpace(totpCode))
	}
	return model.ConsumeTOTPRecoveryKey(db, "server_admin", adminID, recoveryKey)
}

func writeStorageGCError(w http.ResponseWriter, r *http.Request, err error) {
	switch err.Error() {
	case "unauthorized":
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
	case "reauthentication", "second factor":
		writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh administrator authentication is required", nil)
	default:
		writeError(w, r, http.StatusInternalServerError, "STORAGE_UNAVAILABLE", "Garbage collection could not be queued", nil)
	}
}

func requireStorageAdmin(w http.ResponseWriter, r *http.Request) bool {
	if middleware.GetServerAdminFromContext(r.Context()) != nil {
		return true
	}
	writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
	return false
}

func loadStorageOverview(db *gorm.DB, afterRaw, limitRaw string) (storageOverview, error) {
	var result storageOverview
	if db == nil {
		return result, errors.New("database is unavailable")
	}
	limit := 50
	if limitRaw != "" {
		parsed, err := strconv.Atoi(limitRaw)
		if err != nil || parsed < 1 || parsed > 100 {
			return result, errors.New("invalid storage query: limit must be between 1 and 100")
		}
		limit = parsed
	}
	afterID := uint(0)
	if afterRaw != "" {
		parsed, err := strconv.ParseUint(afterRaw, 10, 64)
		if err != nil || parsed == 0 {
			return result, errors.New("invalid storage query: after_id must be a positive integer")
		}
		afterID = uint(parsed)
	}
	var blobAggregates []storageBlobAggregate
	if err := db.Model(&model.Blob{}).Select("registry_id, COUNT(*) AS blob_count, COALESCE(SUM(size), 0) AS blob_bytes, COALESCE(SUM(CASE WHEN ref_count <= 0 THEN 1 ELSE 0 END), 0) AS reclaimable_blobs, COALESCE(SUM(CASE WHEN ref_count <= 0 THEN size ELSE 0 END), 0) AS reclaimable_bytes").Group("registry_id").Scan(&blobAggregates).Error; err != nil {
		return result, err
	}
	var incusAggregates []storageIncusAggregate
	if err := db.Model(&model.IncusImage{}).Select("registry_id, COUNT(*) AS image_count, COALESCE(SUM(metadata_size + root_fs_size), 0) AS image_bytes").Group("registry_id").Scan(&incusAggregates).Error; err != nil {
		return result, err
	}
	blobs := make(map[uint]storageBlobAggregate, len(blobAggregates))
	for _, aggregate := range blobAggregates {
		blobs[aggregate.RegistryID] = aggregate
	}
	incus := make(map[uint]storageIncusAggregate, len(incusAggregates))
	for _, aggregate := range incusAggregates {
		incus[aggregate.RegistryID] = aggregate
	}
	var registries []model.Registry
	if err := db.Select("id", "name", "owner_type", "owner_id").Order("name ASC, id ASC").Find(&registries).Error; err != nil {
		return result, err
	}
	userNames := make(map[uint]string)
	orgNames := make(map[uint]string)
	for _, registry := range registries {
		switch registry.OwnerType {
		case "user":
			var owner model.User
			if db.Select("id", "username").First(&owner, registry.OwnerID).Error == nil {
				userNames[owner.ID] = owner.Username
			}
		case "organization":
			var owner model.Organization
			if db.Select("id", "name", "display_name").First(&owner, registry.OwnerID).Error == nil {
				orgNames[owner.ID] = owner.DisplayName
				if orgNames[owner.ID] == "" {
					orgNames[owner.ID] = owner.Name
				}
			}
		}
	}
	users := make(map[uint]storageOwnerUsage)
	organizations := make(map[uint]storageOwnerUsage)
	for _, registry := range registries {
		blob := blobs[registry.ID]
		image := incus[registry.ID]
		ownerName := ""
		switch registry.OwnerType {
		case "user":
			ownerName = userNames[registry.OwnerID]
		case "organization":
			ownerName = orgNames[registry.OwnerID]
		}
		usage := storageUsage{RegistryID: registry.ID, Registry: registry.Name, OwnerType: registry.OwnerType, OwnerID: registry.OwnerID, OwnerName: ownerName, BlobCount: blob.BlobCount, BlobBytes: blob.BlobBytes, IncusImageCount: image.ImageCount, IncusImageBytes: image.ImageBytes, ReclaimableBlobs: blob.ReclaimableBlobs, ReclaimableBytes: blob.ReclaimableBytes}
		usage.TotalBytes = usage.BlobBytes + usage.IncusImageBytes
		result.ByRegistry = append(result.ByRegistry, usage)
		result.BlobCount += usage.BlobCount
		result.TotalBytes += usage.BlobBytes + usage.IncusImageBytes
		result.ReclaimableBlobs += usage.ReclaimableBlobs
		result.ReclaimableBytes += usage.ReclaimableBytes
		ownerGroups := users
		if registry.OwnerType == "organization" {
			ownerGroups = organizations
		}
		if registry.OwnerType == "user" || registry.OwnerType == "organization" {
			group := ownerGroups[registry.OwnerID]
			group.OwnerID = registry.OwnerID
			group.OwnerName = ownerName
			group.BlobCount += usage.BlobCount
			group.BlobBytes += usage.BlobBytes
			group.TotalBytes += usage.TotalBytes
			group.IncusImageCount += usage.IncusImageCount
			group.IncusImageBytes += usage.IncusImageBytes
			group.ReclaimableBlobs += usage.ReclaimableBlobs
			group.ReclaimableBytes += usage.ReclaimableBytes
			ownerGroups[registry.OwnerID] = group
		}
	}
	for _, usage := range users {
		result.ByUser = append(result.ByUser, usage)
	}
	for _, usage := range organizations {
		result.ByOrganization = append(result.ByOrganization, usage)
	}
	sort.Slice(result.ByUser, func(i, j int) bool { return result.ByUser[i].OwnerID < result.ByUser[j].OwnerID })
	sort.Slice(result.ByOrganization, func(i, j int) bool { return result.ByOrganization[i].OwnerID < result.ByOrganization[j].OwnerID })
	var blobsPage []model.Blob
	query := db.Where("ref_count <= ? AND id > ?", 0, afterID).Order("id ASC").Limit(limit + 1)
	if err := query.Find(&blobsPage).Error; err != nil {
		return result, err
	}
	more := len(blobsPage) > limit
	if more {
		blobsPage = blobsPage[:limit]
	}
	registryByID := make(map[uint]string, len(registries))
	for _, registry := range registries {
		registryByID[registry.ID] = registry.Name
	}
	for _, blob := range blobsPage {
		var repository model.Repository
		if err := db.Select("id", "name").First(&repository, blob.RepositoryID).Error; err != nil {
			return result, err
		}
		result.Reclaimable = append(result.Reclaimable, storageBlobView{ID: blob.ID, Registry: registryByID[blob.RegistryID], Repository: repository.Name, Digest: blob.Digest, Size: blob.Size, CreatedAt: blob.CreatedAt})
		if more && blob.ID > result.NextAfterID {
			result.NextAfterID = blob.ID
		}
	}
	if result.NextAfterID == 0 {
		result.NextAfterID = 0
	}
	if err := db.Where("created_at >= ?", time.Now().UTC().Add(-30*24*time.Hour)).Order("created_at DESC, id DESC").Limit(10).Find(&result.Operations).Error; err != nil {
		return result, err
	}
	return result, nil
}

// AdminStoragePage renders the storage overview and its no-JavaScript GC form.
func AdminStoragePage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		pageErrorKey := ""
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			if err := r.ParseForm(); err != nil {
				pageErrorKey = "admin.storage.invalid_request"
			} else {
				input := storageGCRequest{CurrentPassword: r.FormValue("current_password"), ConfirmPassword: r.FormValue("confirm_password"), Confirm: r.FormValue("confirm"), TOTPCode: r.FormValue("totp_code"), RecoveryKey: r.FormValue("recovery_key")}
				if err := validateStorageGCRequest(input); err != nil {
					pageErrorKey = "admin.storage.invalid_request"
				} else {
					operation, err := queueStorageGarbageCollection(db, admin, input, r)
					if err != nil {
						if err.Error() == "reauthentication" || err.Error() == "second factor" {
							pageErrorKey = "admin.storage.reauthentication_failed"
						} else {
							pageErrorKey = "admin.storage.queue_failed"
						}
					} else {
						http.Redirect(w, r, r.URL.Path+"?notice=queued&operation="+url.QueryEscape(operation.ID), http.StatusSeeOther)
						return
					}
				}
			}
		}
		if templates == nil {
			http.Error(w, "Storage page is unavailable", http.StatusInternalServerError)
			return
		}
		view, err := loadStorageOverview(db, "", "100")
		if err != nil {
			http.Error(w, "Storage totals are unavailable", http.StatusInternalServerError)
			return
		}
		view.TOTPEnabled, err = model.HasEnabledTOTP(db, "server_admin", admin.ID)
		if err != nil {
			http.Error(w, "Administrator security data is unavailable", http.StatusInternalServerError)
			return
		}
		adminView := newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.shell.storage"))
		adminView.CurrentPage = "storage"
		adminView.Description = i18n.Translate(adminView.Language, "admin.storage.description")
		if pageErrorKey != "" {
			adminView.Error = i18n.Translate(adminView.Language, pageErrorKey)
		}
		if err := loadAdminPreferences(db, admin, &adminView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		applyPageBranding(&adminView.ApplicationName, &adminView.Tagline, branding)
		if r.URL.Query().Get("notice") == "queued" {
			adminView.Notice = i18n.TranslateFormat(adminView.Language, "admin.storage.queued_notice", map[string]string{"id": r.URL.Query().Get("operation")})
		} else {
			adminView.Notice = adminPageNotice(r.URL.Query().Get("notice"), adminView.Language)
		}
		page, err := parseAdminShellPage(templates, "server/template/page/admin_storage.tmpl")
		if err != nil {
			http.Error(w, "Storage page is unavailable", http.StatusInternalServerError)
			return
		}
		viewData := struct {
			adminPageView
			storageOverview
		}{adminView, view}
		renderAdminTemplate(w, page, viewData, r, cfg)
	}
}
