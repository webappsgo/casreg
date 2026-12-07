package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	PrivacyRequestExport    = "export"
	PrivacyRequestDeletion  = "delete"
	PrivacyRequestQueued    = "queued"
	PrivacyRequestProcess   = "processing"
	PrivacyRequestReady     = "ready"
	PrivacyRequestFailed    = "failed"
	PrivacyRequestExpired   = "expired"
	PrivacyRequestComplete  = "completed"
	PrivacyRequestCancelled = "cancelled"
)

var ErrPrivacyRequest = errors.New("privacy request is unavailable")

// PrivacyDataRequest tracks an account-owned export or deletion operation.
type PrivacyDataRequest struct {
	ID                  string     `gorm:"primaryKey;size:36" json:"id"`
	UserID              uint       `gorm:"not null;index:idx_privacy_request_owner,priority:1" json:"-"`
	SubjectID           string     `gorm:"not null;size:36" json:"-"`
	Kind                string     `gorm:"not null;size:16;index:idx_privacy_request_state,priority:1" json:"kind"`
	Status              string     `gorm:"not null;size:16;index:idx_privacy_request_state,priority:2" json:"status"`
	CreatedAt           time.Time  `gorm:"not null;index" json:"created_at"`
	NotBefore           *time.Time `json:"not_before,omitempty"`
	ClaimedAt           *time.Time `json:"claimed_at,omitempty"`
	ClaimedBy           string     `gorm:"size:128" json:"-"`
	Attempts            int        `gorm:"not null;default:0" json:"attempts"`
	CompletedAt         *time.Time `json:"completed_at,omitempty"`
	TerminalAt          *time.Time `json:"terminal_at,omitempty"`
	ExportReadyAt       *time.Time `json:"export_ready_at,omitempty"`
	ExportExpiresAt     *time.Time `json:"export_expires_at,omitempty"`
	ExportPath          string     `gorm:"size:4096" json:"-"`
	ExportSize          int64      `json:"export_size,omitempty"`
	ErrorCode           string     `gorm:"size:64" json:"error_code,omitempty"`
	CapabilityHash      string     `gorm:"size:64" json:"-"`
	CapabilityExpiresAt *time.Time `json:"-"`
	CapabilityUsedAt    *time.Time `json:"-"`
	ActiveKey           *string    `gorm:"uniqueIndex" json:"-"`
}

// CreatePrivacyDataRequest creates or returns the active request for this owner and kind.
func CreatePrivacyDataRequest(db *gorm.DB, userID uint, kind string, now time.Time) (PrivacyDataRequest, string, bool, error) {
	if userID == 0 || kind != PrivacyRequestExport && kind != PrivacyRequestDeletion {
		return PrivacyDataRequest{}, "", false, ErrPrivacyRequest
	}
	now = now.UTC()
	var request PrivacyDataRequest
	var capability string
	created := false
	err := db.Transaction(func(tx *gorm.DB) error {
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ? AND kind = ? AND status IN ?", userID, kind, []string{PrivacyRequestQueued, PrivacyRequestProcess, PrivacyRequestReady}).Order("created_at DESC").First(&request).Error
		if err == nil {
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		subjectID := uuid.NewString()
		activeKey := privacyRequestActiveKey(userID, kind)
		request = PrivacyDataRequest{ID: uuid.NewString(), UserID: userID, SubjectID: subjectID, Kind: kind, Status: PrivacyRequestQueued, CreatedAt: now, ActiveKey: &activeKey}
		if kind == PrivacyRequestDeletion {
			notBefore := now.Add(24 * time.Hour)
			request.NotBefore = &notBefore
			capabilityBytes := make([]byte, 32)
			if _, err := rand.Read(capabilityBytes); err != nil {
				return err
			}
			capability = base64.RawURLEncoding.EncodeToString(capabilityBytes)
			capabilityHash := sha256.Sum256([]byte(capability))
			request.CapabilityHash = hex.EncodeToString(capabilityHash[:])
		}
		if err := tx.Create(&request).Error; err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) || strings.Contains(strings.ToLower(err.Error()), "unique constraint") || strings.Contains(strings.ToLower(err.Error()), "duplicate key") {
			if findErr := db.Where("user_id = ? AND kind = ? AND status IN ?", userID, kind, []string{PrivacyRequestQueued, PrivacyRequestProcess, PrivacyRequestReady}).Order("created_at DESC").First(&request).Error; findErr == nil {
				return request, "", false, nil
			}
		}
		return PrivacyDataRequest{}, "", false, err
	}
	return request, capability, created, nil
}

func privacyRequestActiveKey(userID uint, kind string) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d:%s", userID, kind)))
	return hex.EncodeToString(digest[:])
}

// ConsumePrivacyReauthProof consumes the current session's fresh proof atomically.
func ConsumePrivacyReauthProof(db *gorm.DB, userID uint, sessionBinding string, now time.Time) error {
	if err := ConsumePasskeyReauthProof(db, userID, sessionBinding, now.UTC()); err != nil {
		return ErrPrivacyRequest
	}
	return nil
}

// RequestForOwner returns only the matching account's request metadata.
func RequestForOwner(db *gorm.DB, userID uint, requestID string) (PrivacyDataRequest, error) {
	var request PrivacyDataRequest
	if userID == 0 || !isUUID(requestID) {
		return PrivacyDataRequest{}, ErrPrivacyRequest
	}
	if err := db.Where("user_id = ? AND id = ?", userID, requestID).First(&request).Error; err != nil {
		return PrivacyDataRequest{}, ErrPrivacyRequest
	}
	return request, nil
}

// CancelPrivacyDeletion cancels a queued deletion request before its worker claims it.
func CancelPrivacyDeletion(db *gorm.DB, userID uint, requestID string, now time.Time) error {
	now = now.UTC()
	result := db.Model(&PrivacyDataRequest{}).Where("user_id = ? AND id = ? AND kind = ? AND status = ? AND not_before > ?", userID, requestID, PrivacyRequestDeletion, PrivacyRequestQueued, now).Updates(map[string]any{"status": PrivacyRequestCancelled, "terminal_at": now, "capability_expires_at": now.Add(30 * 24 * time.Hour), "active_key": nil})
	if result.Error != nil || result.RowsAffected != 1 {
		return ErrPrivacyRequest
	}
	return nil
}

// SetDeletionStatusCapabilityExpiry stores only the terminal-status expiry time.
func SetDeletionStatusCapabilityExpiry(db *gorm.DB, requestID string, expiresAt time.Time) error {
	if !isUUID(requestID) || !expiresAt.After(time.Now().UTC()) {
		return ErrPrivacyRequest
	}
	result := db.Model(&PrivacyDataRequest{}).Where("id = ? AND kind = ? AND capability_hash <> ''", requestID, PrivacyRequestDeletion).Update("capability_expires_at", expiresAt.UTC())
	if result.Error != nil || result.RowsAffected != 1 {
		return ErrPrivacyRequest
	}
	return nil
}

// ConsumeDeletionStatusCapability consumes the one-time capability and returns safe state.
func ConsumeDeletionStatusCapability(db *gorm.DB, requestID, token string, now time.Time) (PrivacyDataRequest, error) {
	var request PrivacyDataRequest
	if !isUUID(requestID) || token == "" {
		return PrivacyDataRequest{}, ErrPrivacyRequest
	}
	hash := sha256.Sum256([]byte(token))
	now = now.UTC()
	err := db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&PrivacyDataRequest{}).Where("id = ? AND kind = ? AND capability_hash = ? AND capability_expires_at > ? AND capability_used_at IS NULL AND status IN ?", requestID, PrivacyRequestDeletion, hex.EncodeToString(hash[:]), now, []string{PrivacyRequestComplete, PrivacyRequestFailed, PrivacyRequestCancelled}).Updates(map[string]any{"capability_used_at": now})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPrivacyRequest
		}
		return tx.Where("id = ?", requestID).First(&request).Error
	})
	if err != nil {
		return PrivacyDataRequest{}, ErrPrivacyRequest
	}
	return request, nil
}

// ClaimPrivacyDataRequest claims one eligible request using a conditional update.
func ClaimPrivacyDataRequest(db *gorm.DB, worker string, now time.Time) (PrivacyDataRequest, error) {
	if worker == "" {
		return PrivacyDataRequest{}, ErrPrivacyRequest
	}
	now = now.UTC()
	var request PrivacyDataRequest
	err := db.Transaction(func(tx *gorm.DB) error {
		query := tx.Where("status = ? AND (not_before IS NULL OR not_before <= ?)", PrivacyRequestQueued, now).Order("created_at ASC").First(&request)
		if errors.Is(query.Error, gorm.ErrRecordNotFound) {
			query = tx.Where("status = ? AND claimed_at < ?", PrivacyRequestProcess, now.Add(-15*time.Minute)).Order("claimed_at ASC").First(&request)
		}
		if query.Error != nil {
			return query.Error
		}
		if request.Status == PrivacyRequestProcess && request.Attempts >= 3 {
			request.Status = PrivacyRequestFailed
			request.ErrorCode = "worker_lost"
			request.TerminalAt = &now
			if err := tx.Model(&request).Updates(map[string]any{"status": request.Status, "error_code": request.ErrorCode, "completed_at": now, "terminal_at": now, "capability_expires_at": now.Add(30 * 24 * time.Hour), "active_key": nil}).Error; err != nil {
				return err
			}
			return tx.Where("id = ?", request.ID).First(&request).Error
		}
		result := tx.Model(&PrivacyDataRequest{}).Where("id = ? AND status IN ?", request.ID, []string{PrivacyRequestQueued, PrivacyRequestProcess}).Updates(map[string]any{"status": PrivacyRequestProcess, "claimed_at": now, "claimed_by": worker, "attempts": gorm.Expr("attempts + 1")})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPrivacyRequest
		}
		return tx.Where("id = ?", request.ID).First(&request).Error
	})
	if err != nil {
		return PrivacyDataRequest{}, err
	}
	return request, nil
}

// WriteEncryptedPrivacyExport stores a mode-0600 AES-GCM encrypted export atomically.
func WriteEncryptedPrivacyExport(root, requestID string, key []byte, payload any) (string, int64, error) {
	if !isUUID(requestID) || len(key) != 32 {
		return "", 0, ErrPrivacyRequest
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return "", 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", 0, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, err
	}
	ciphertext := append(nonce, gcm.Seal(nil, nonce, plain, []byte(requestID))...)
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", 0, err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", 0, ErrPrivacyRequest
	}
	if err := os.Chmod(root, 0700); err != nil {
		return "", 0, err
	}
	path := filepath.Join(root, requestID+".enc")
	tmp, err := os.CreateTemp(root, ".privacy-*.tmp")
	if err != nil {
		return "", 0, err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if _, err := tmp.Write(ciphertext); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return "", 0, err
	}
	return path, int64(len(plain)), nil
}

// ReadEncryptedPrivacyExport authenticates and decrypts a request-owned export.
func ReadEncryptedPrivacyExport(path, requestID string, key []byte) ([]byte, error) {
	if len(key) != 32 || !isUUID(requestID) || filepath.Base(path) != requestID+".enc" {
		return nil, ErrPrivacyRequest
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrPrivacyRequest
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	ciphertext, err := io.ReadAll(io.LimitReader(file, 64<<20))
	if err != nil || len(ciphertext) < 12 {
		return nil, ErrPrivacyRequest
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, ErrPrivacyRequest
	}
	plain, err := gcm.Open(nil, ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():], []byte(requestID))
	if err != nil {
		return nil, ErrPrivacyRequest
	}
	return plain, nil
}

// MarkPrivacyExportReady makes a completed export available for seven days.
func MarkPrivacyExportReady(db *gorm.DB, requestID, filePath string, size int64, now time.Time) error {
	now = now.UTC()
	expires := now.Add(7 * 24 * time.Hour)
	result := db.Model(&PrivacyDataRequest{}).Where("id = ? AND kind = ? AND status = ?", requestID, PrivacyRequestExport, PrivacyRequestProcess).Updates(map[string]any{"status": PrivacyRequestReady, "export_path": filePath, "export_size": size, "export_ready_at": now, "export_expires_at": expires, "completed_at": now, "terminal_at": now})
	if result.Error != nil || result.RowsAffected != 1 {
		return fmt.Errorf("mark export ready: %w", ErrPrivacyRequest)
	}
	return nil
}

// MarkPrivacyRequestFailed stores only a stable error code.
func MarkPrivacyRequestFailed(db *gorm.DB, requestID, code string, now time.Time) error {
	if code == "" || len(code) > 64 {
		code = "processing_failed"
	}
	now = now.UTC()
	result := db.Model(&PrivacyDataRequest{}).Where("id = ? AND status = ?", requestID, PrivacyRequestProcess).Updates(map[string]any{"status": PrivacyRequestFailed, "error_code": code, "completed_at": now, "terminal_at": now, "capability_expires_at": now.Add(30 * 24 * time.Hour), "active_key": nil})
	if result.Error != nil || result.RowsAffected != 1 {
		return ErrPrivacyRequest
	}
	return nil
}

// CleanupPrivacyRequests expires export files and purges terminal metadata after retention.
func CleanupPrivacyRequests(db *gorm.DB, now time.Time) error {
	now = now.UTC()
	var expired []PrivacyDataRequest
	if err := db.Where("status = ? AND export_expires_at <= ?", PrivacyRequestReady, now).Find(&expired).Error; err != nil {
		return err
	}
	for _, request := range expired {
		if request.ExportPath != "" {
			if err := os.Remove(request.ExportPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := db.Model(&request).Updates(map[string]any{"status": PrivacyRequestExpired, "export_path": "", "active_key": nil}).Error; err != nil {
			return err
		}
	}
	return db.Where("terminal_at < ?", now.Add(-30*24*time.Hour)).Delete(&PrivacyDataRequest{}).Error
}

func isUUID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed.String() == value
}

// BuildUserPrivacyExport collects a bounded, secret-free snapshot of the account and its owned content.
func BuildUserPrivacyExport(db *gorm.DB, userID uint) (map[string]any, error) {
	if userID == 0 {
		return nil, ErrPrivacyRequest
	}
	var user User
	if err := db.Select("id", "username", "email", "email_verified", "notification_email", "notification_email_verified", "first_name", "last_name", "display_name", "avatar_type", "avatar_url", "avatar_files", "bio", "location", "website", "visibility", "org_visibility", "timezone", "created_at", "updated_at").First(&user, userID).Error; err != nil {
		return nil, err
	}
	var preference UserPreference
	if err := db.Where("user_id = ?", userID).First(&preference).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	var sessions []UserSession
	if err := db.Select("id", "ip_address", "user_agent", "location", "started_at", "last_active_at", "expires_at", "revoked_at").Where("user_id = ?", userID).Order("started_at ASC").Find(&sessions).Error; err != nil {
		return nil, err
	}
	var activity []UserActivity
	if err := db.Where("user_id = ?", userID).Order("occurred_at ASC").Find(&activity).Error; err != nil {
		return nil, err
	}
	var registries []Registry
	if err := db.Where("owner_type = ? AND owner_id = ?", "user", userID).Order("id ASC").Find(&registries).Error; err != nil {
		return nil, err
	}
	repositoryData := make([]map[string]any, 0)
	for _, registry := range registries {
		var repositories []Repository
		if err := db.Where("registry_id = ?", registry.ID).Order("id ASC").Find(&repositories).Error; err != nil {
			return nil, err
		}
		for _, repository := range repositories {
			var tags []Tag
			if err := db.Where("repository_id = ?", repository.ID).Order("id ASC").Find(&tags).Error; err != nil {
				return nil, err
			}
			var manifests []Manifest
			if err := db.Where("repository_id = ?", repository.ID).Order("id ASC").Find(&manifests).Error; err != nil {
				return nil, err
			}
			manifestData := make([]map[string]any, 0, len(manifests))
			for _, manifest := range manifests {
				var layers []Layer
				if err := db.Where("manifest_id = ?", manifest.ID).Order("layer_index ASC").Find(&layers).Error; err != nil {
					return nil, err
				}
				var blobs []Blob
				if err := db.Table("blobs").Joins("JOIN manifest_blobs ON manifest_blobs.blob_id = blobs.id").Where("manifest_blobs.manifest_id = ?", manifest.ID).Select("blobs.id, blobs.created_at, blobs.updated_at, blobs.deleted_at, blobs.registry_id, blobs.repository_id, blobs.digest, blobs.media_type, blobs.size, blobs.compression_type, blobs.ref_count").Order("blobs.id ASC").Scan(&blobs).Error; err != nil {
					return nil, err
				}
				manifestData = append(manifestData, map[string]any{"manifest": manifest, "layers": layers, "blobs": blobs})
			}
			var pullStats []PullStat
			if err := db.Where("resource_type = ? AND resource_id = ?", PullResourceOCIRepository, repository.ID).Order("date ASC").Find(&pullStats).Error; err != nil {
				return nil, err
			}
			repositoryData = append(repositoryData, map[string]any{"registry": registry, "repository": repository, "tags": tags, "manifests": manifestData, "pull_stats": pullStats})
		}
	}
	var memberships []OrganizationMember
	if err := db.Where("user_id = ?", userID).Order("organization_id ASC").Find(&memberships).Error; err != nil {
		return nil, err
	}
	var tickets []Ticket
	if db.Migrator().HasTable(&Ticket{}) {
		if err := db.Where("user_id = ?", userID).Order("id ASC").Find(&tickets).Error; err != nil {
			return nil, err
		}
	}
	var issues []Issue
	if db.Migrator().HasTable(&Issue{}) {
		if err := db.Where("author_id = ?", userID).Order("id ASC").Find(&issues).Error; err != nil {
			return nil, err
		}
	}
	var issueComments []IssueComment
	if db.Migrator().HasTable(&IssueComment{}) {
		if err := db.Where("user_id = ?", userID).Order("id ASC").Find(&issueComments).Error; err != nil {
			return nil, err
		}
	}
	var ticketComments []TicketComment
	if db.Migrator().HasTable(&TicketComment{}) {
		if err := db.Where("user_id = ?", userID).Order("id ASC").Find(&ticketComments).Error; err != nil {
			return nil, err
		}
	}
	var attachments []TicketAttachment
	if db.Migrator().HasTable(&TicketAttachment{}) {
		if err := db.Where("owner_id = ?", userID).Order("id ASC").Find(&attachments).Error; err != nil {
			return nil, err
		}
	}
	var supportArticles []SupportArticle
	if db.Migrator().HasTable(&SupportArticle{}) {
		if err := db.Where("author_id = ?", userID).Order("id ASC").Find(&supportArticles).Error; err != nil {
			return nil, err
		}
	}
	var chatSessions []SupportChatSession
	if db.Migrator().HasTable(&SupportChatSession{}) {
		if err := db.Where("user_id = ? OR agent_id = ?", userID, userID).Order("id ASC").Find(&chatSessions).Error; err != nil {
			return nil, err
		}
	}
	var chatMessages []SupportChatMessage
	if db.Migrator().HasTable(&SupportChatMessage{}) {
		if err := db.Where("user_id = ?", userID).Order("id ASC").Find(&chatMessages).Error; err != nil {
			return nil, err
		}
	}
	var incusImages []IncusImage
	if db.Migrator().HasTable(&IncusImage{}) {
		query := db.Where("pushed_by = ?", userID)
		if len(registries) > 0 {
			registryIDs := make([]uint, 0, len(registries))
			for _, registry := range registries {
				registryIDs = append(registryIDs, registry.ID)
			}
			query = db.Where("pushed_by = ? OR registry_id IN ?", userID, registryIDs)
		}
		if err := query.Order("id ASC").Find(&incusImages).Error; err != nil {
			return nil, err
		}
	}
	var incusAliases []IncusAlias
	if db.Migrator().HasTable(&IncusAlias{}) && len(incusImages) > 0 {
		imageIDs := make([]uint, 0, len(incusImages))
		for _, image := range incusImages {
			imageIDs = append(imageIDs, image.ID)
		}
		if err := db.Where("incus_image_id IN ?", imageIDs).Order("id ASC").Find(&incusAliases).Error; err != nil {
			return nil, err
		}
	}
	var incusOperations []IncusOperation
	if db.Migrator().HasTable(&IncusOperation{}) {
		if err := db.Where("user_id = ?", userID).Order("id ASC").Find(&incusOperations).Error; err != nil {
			return nil, err
		}
	}
	var quotas []Quota
	if db.Migrator().HasTable(&Quota{}) {
		if err := db.Where("entity_type = ? AND entity_id = ?", EntityTypeUser, userID).Order("id ASC").Find(&quotas).Error; err != nil {
			return nil, err
		}
	}
	var consents []UserConsent
	if db.Migrator().HasTable(&UserConsent{}) {
		if err := db.Where("user_id = ?", userID).Order("occurred_at ASC, id ASC").Find(&consents).Error; err != nil {
			return nil, err
		}
	}
	assets := map[string]map[string]string{}
	if err := json.Unmarshal([]byte(user.AvatarFiles), &assets); err != nil {
		assets = map[string]map[string]string{}
	}
	return map[string]any{
		"format":                         1,
		"profile":                        user,
		"preferences":                    preference,
		"sessions":                       sessions,
		"activity":                       activity,
		"organization_memberships":       memberships,
		"owned_registry_repositories":    repositoryData,
		"consent_history":                consents,
		"uploaded_profile_assets":        assets,
		"authored_tickets":               tickets,
		"authored_issues":                issues,
		"authored_issue_comments":        issueComments,
		"authored_ticket_comments":       ticketComments,
		"owned_ticket_attachments":       attachments,
		"authored_support_articles":      supportArticles,
		"support_chat_sessions":          chatSessions,
		"authored_support_chat_messages": chatMessages,
		"incus_images":                   incusImages,
		"incus_aliases":                  incusAliases,
		"incus_operations":               incusOperations,
		"quotas":                         quotas,
	}, nil
}

// ProcessPrivacyDeletion atomically removes account-owned state and completes its request.
func ProcessPrivacyDeletion(db *gorm.DB, requestID string, now time.Time, cleanupAvatar func(uint, string) error) error {
	if !isUUID(requestID) {
		return ErrPrivacyRequest
	}
	now = now.UTC()
	avatarFiles := ""
	avatarOwnerID := uint(0)
	err := db.Transaction(func(tx *gorm.DB) error {
		var request PrivacyDataRequest
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND kind = ? AND status = ? AND not_before <= ?", requestID, PrivacyRequestDeletion, PrivacyRequestProcess, now).First(&request).Error; err != nil {
			return ErrPrivacyRequest
		}
		var owned int64
		if err := tx.Model(&OrganizationMember{}).Where("user_id = ? AND role = ?", request.UserID, OrgRoleOwner).Count(&owned).Error; err != nil || owned != 0 {
			return ErrPrivacyRequest
		}
		var user User
		if err := tx.First(&user, request.UserID).Error; err != nil {
			return err
		}
		avatarFiles = user.AvatarFiles
		avatarOwnerID = request.UserID
		unscoped := func() *gorm.DB { return cleanModelDB(tx).Unscoped() }
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&Token{}).Error; err != nil {
			return err
		}
		if err := cleanModelDB(tx).Where("user_id = ?", request.UserID).Delete(&UserSession{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&UserPreference{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&UserConsent{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&UserActivity{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&UserDeletion{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&UserActivation{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&EmailVerification{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&PasswordReset{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("account_kind = ? AND account_id = ?", "user", request.UserID).Delete(&PasswordHistory{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&TOTPSecret{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&TOTPEnrollment{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&TOTPRecoveryKey{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&RecoveryKey{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&RecoveryAcknowledgement{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&Passkey{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&PasskeyChallenge{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&WebAuthnChallenge{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&PasskeyAssertionChallenge{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&PasskeyReauthProof{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&ReauthProof{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_type = ? AND user_id = ?", "user", request.UserID).Delete(&PendingPasskey{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&PartialSession{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&OrganizationMember{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&Notification{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("entity_type = ? AND entity_id = ?", EntityTypeUser, request.UserID).Delete(&Quota{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&IncusOperation{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&BlobUpload{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("owner_id = ?", request.UserID).Delete(&TicketAttachment{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("author_id = ?", request.UserID).Delete(&SupportArticle{}).Error; err != nil {
			return err
		}
		if unscoped().Migrator().HasTable(&SupportAgentProfile{}) {
			if err := unscoped().Where("user_id = ?", request.UserID).Delete(&SupportAgentProfile{}).Error; err != nil {
				return err
			}
		}
		if unscoped().Migrator().HasTable(&SupportCannedResponse{}) {
			if err := unscoped().Where("owner_id = ? AND scope = ?", request.UserID, "personal").Delete(&SupportCannedResponse{}).Error; err != nil {
				return err
			}
		}
		var customerChatIDs []uint
		var agentChatIDs []uint
		if unscoped().Migrator().HasTable(&SupportChatSession{}) {
			if err := unscoped().Model(&SupportChatSession{}).Where("user_id = ?", request.UserID).Pluck("id", &customerChatIDs).Error; err != nil {
				return err
			}
			if err := unscoped().Model(&SupportChatSession{}).Where("agent_id = ? AND user_id <> ?", request.UserID, request.UserID).Pluck("id", &agentChatIDs).Error; err != nil {
				return err
			}
		}
		if unscoped().Migrator().HasTable(&SupportChatMessage{}) {
			if err := unscoped().Where("user_id = ? OR session_id IN ?", request.UserID, customerChatIDs).Delete(&SupportChatMessage{}).Error; err != nil {
				return err
			}
		}
		if len(agentChatIDs) > 0 {
			if err := unscoped().Model(&SupportChatSession{}).Where("id IN ?", agentChatIDs).Update("agent_id", nil).Error; err != nil {
				return err
			}
		}
		if unscoped().Migrator().HasTable(&SupportChatSession{}) && len(customerChatIDs) > 0 {
			if err := unscoped().Where("id IN ?", customerChatIDs).Delete(&SupportChatSession{}).Error; err != nil {
				return err
			}
		}
		var ownedTickets []uint
		if err := unscoped().Model(&Ticket{}).Unscoped().Where("user_id = ?", request.UserID).Pluck("id", &ownedTickets).Error; err != nil {
			return err
		}
		if len(ownedTickets) > 0 {
			if err := unscoped().Where("ticket_id IN ?", ownedTickets).Delete(&TicketAttachment{}).Error; err != nil {
				return err
			}
			if err := unscoped().Where("ticket_id IN ?", ownedTickets).Delete(&GuestSupportTicket{}).Error; err != nil {
				return err
			}
		}
		if err := unscoped().Model(&Ticket{}).Where("assigned_to = ?", request.UserID).Update("assigned_to", nil).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ? OR ticket_id IN ?", request.UserID, ownedTickets).Delete(&TicketComment{}).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&Ticket{}).Error; err != nil {
			return err
		}
		if unscoped().Migrator().HasTable(&TicketComment{}) {
			if err := unscoped().Where("user_id = ?", request.UserID).Delete(&TicketComment{}).Error; err != nil {
				return err
			}
		}
		var authoredIssueIDs []uint
		if unscoped().Migrator().HasTable(&Issue{}) {
			if err := unscoped().Model(&Issue{}).Where("author_id = ?", request.UserID).Pluck("id", &authoredIssueIDs).Error; err != nil {
				return err
			}
		}
		if unscoped().Migrator().HasTable(&IssueComment{}) {
			if err := unscoped().Where("user_id = ? OR issue_id IN ?", request.UserID, authoredIssueIDs).Delete(&IssueComment{}).Error; err != nil {
				return err
			}
		}
		if unscoped().Migrator().HasTable(&Issue{}) {
			if len(authoredIssueIDs) > 0 {
				if unscoped().Migrator().HasTable("issue_label_relations") {
					if err := unscoped().Exec("DELETE FROM issue_label_relations WHERE issue_id IN ?", authoredIssueIDs).Error; err != nil {
						return err
					}
				}
				if err := unscoped().Where("id IN ?", authoredIssueIDs).Delete(&Issue{}).Error; err != nil {
					return err
				}
			}
			if err := unscoped().Model(&Issue{}).Where("assigned_to = ? OR closed_by = ?", request.UserID, request.UserID).Updates(map[string]any{"assigned_to": nil, "closed_by": nil}).Error; err != nil {
				return err
			}
		}
		var registries []Registry
		if err := unscoped().Where("owner_type = ? AND owner_id = ?", "user", request.UserID).Find(&registries).Error; err != nil {
			return err
		}
		registryIDs := make([]uint, 0, len(registries))
		for _, registry := range registries {
			registryIDs = append(registryIDs, registry.ID)
		}
		var repositoryIDs []uint
		if len(registryIDs) > 0 {
			if err := unscoped().Where("entity_type = ? AND entity_id IN ?", EntityTypeRegistry, registryIDs).Delete(&Quota{}).Error; err != nil {
				return err
			}
			var incusImages []uint
			if err := unscoped().Model(&IncusImage{}).Where("registry_id IN ?", registryIDs).Pluck("id", &incusImages).Error; err != nil {
				return err
			}
			if len(incusImages) > 0 {
				if err := unscoped().Where("image_id IN ?", incusImages).Delete(&IncusOperation{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("resource_type = ? AND resource_id IN ?", PullResourceIncusImage, incusImages).Delete(&PullStat{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("incus_image_id IN ?", incusImages).Delete(&IncusAlias{}).Error; err != nil {
					return err
				}
			}
			if err := unscoped().Where("registry_id IN ?", registryIDs).Delete(&IncusAlias{}).Error; err != nil {
				return err
			}
			if err := unscoped().Where("registry_id IN ?", registryIDs).Delete(&IncusImage{}).Error; err != nil {
				return err
			}
			if err := unscoped().Where("registry_id IN ? OR user_id = ?", registryIDs, request.UserID).Delete(&BlobUpload{}).Error; err != nil {
				return err
			}
			var repositories []Repository
			if err := unscoped().Where("registry_id IN ?", registryIDs).Find(&repositories).Error; err != nil {
				return err
			}
			repositoryIDs = make([]uint, 0, len(repositories))
			for _, repository := range repositories {
				repositoryIDs = append(repositoryIDs, repository.ID)
			}
			if len(repositoryIDs) > 0 {
				if err := unscoped().Where("entity_type = ? AND entity_id IN ?", EntityTypeRepository, repositoryIDs).Delete(&Quota{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&BlobUpload{}).Error; err != nil {
					return err
				}
				var tagIDs []uint
				if err := unscoped().Model(&Tag{}).Where("repository_id IN ?", repositoryIDs).Pluck("id", &tagIDs).Error; err != nil {
					return err
				}
				if len(tagIDs) > 0 {
					var scanIDs []uint
					if err := unscoped().Model(&ScanResult{}).Where("tag_id IN ?", tagIDs).Pluck("id", &scanIDs).Error; err != nil {
						return err
					}
					if len(scanIDs) > 0 {
						if err := unscoped().Where("scan_result_id IN ?", scanIDs).Delete(&Vulnerability{}).Error; err != nil {
							return err
						}
						if err := unscoped().Where("id IN ?", scanIDs).Delete(&ScanResult{}).Error; err != nil {
							return err
						}
					}
					if err := unscoped().Where("tag_id IN ?", tagIDs).Delete(&SignatureVerification{}).Error; err != nil {
						return err
					}
					if err := unscoped().Where("resource_type = ? AND resource_id IN ?", PullResourceOCITag, tagIDs).Delete(&PullStat{}).Error; err != nil {
						return err
					}
				}
				var registryIssueIDs []uint
				if err := unscoped().Model(&Issue{}).Where("repository_id IN ?", repositoryIDs).Pluck("id", &registryIssueIDs).Error; err != nil {
					return err
				}
				if len(registryIssueIDs) > 0 {
					if err := unscoped().Where("issue_id IN ?", registryIssueIDs).Delete(&IssueComment{}).Error; err != nil {
						return err
					}
					if unscoped().Migrator().HasTable("issue_label_relations") {
						if err := unscoped().Exec("DELETE FROM issue_label_relations WHERE issue_id IN ?", registryIssueIDs).Error; err != nil {
							return err
						}
					}
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&Issue{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&Tag{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&IssueLabel{}).Error; err != nil {
					return err
				}
				var manifestIDs []uint
				if err := unscoped().Model(&Manifest{}).Where("repository_id IN ?", repositoryIDs).Pluck("id", &manifestIDs).Error; err != nil {
					return err
				}
				if len(manifestIDs) > 0 {
					if unscoped().Migrator().HasTable("manifest_blobs") {
						if err := unscoped().Exec("DELETE FROM manifest_blobs WHERE manifest_id IN ?", manifestIDs).Error; err != nil {
							return err
						}
					}
					if err := unscoped().Where("manifest_id IN ?", manifestIDs).Delete(&Layer{}).Error; err != nil {
						return err
					}
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&Manifest{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&Blob{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("resource_type = ? AND resource_id IN ?", PullResourceOCIRepository, repositoryIDs).Delete(&PullStat{}).Error; err != nil {
					return err
				}
				if err := unscoped().Where("repository_id IN ?", repositoryIDs).Delete(&Repository{}).Error; err != nil {
					return err
				}
			}
			if err := unscoped().Where("id IN ?", registryIDs).Delete(&Registry{}).Error; err != nil {
				return err
			}
		}
		var ownedWebhooks []uint
		webhookQuery := unscoped().Model(&Webhook{}).Where("entity_type = ? AND entity_id = ?", EntityTypeUser, request.UserID)
		if len(registryIDs) > 0 {
			webhookQuery = webhookQuery.Or("entity_type = ? AND entity_id IN ?", EntityTypeRegistry, registryIDs)
		}
		if len(repositoryIDs) > 0 {
			webhookQuery = webhookQuery.Or("entity_type = ? AND entity_id IN ?", EntityTypeRepository, repositoryIDs)
		}
		if err := webhookQuery.Pluck("id", &ownedWebhooks).Error; err != nil {
			return err
		}
		if len(ownedWebhooks) > 0 {
			if err := unscoped().Where("webhook_id IN ?", ownedWebhooks).Delete(&WebhookDelivery{}).Error; err != nil {
				return err
			}
			if err := unscoped().Where("id IN ?", ownedWebhooks).Delete(&Webhook{}).Error; err != nil {
				return err
			}
		}
		if len(registryIDs) == 0 {
			if err := unscoped().Model(&IncusImage{}).Where("pushed_by = ?", request.UserID).Update("pushed_by", 0).Error; err != nil {
				return err
			}
		} else if err := unscoped().Model(&IncusImage{}).Where("pushed_by = ? AND registry_id NOT IN ?", request.UserID, registryIDs).Update("pushed_by", 0).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&IssueComment{}).Error; err != nil {
			return err
		}
		if err := unscoped().Delete(&user).Error; err != nil {
			return err
		}
		if err := unscoped().Model(&PrivacyDataRequest{}).Where("id = ?", request.ID).Updates(map[string]any{"user_id": 0, "status": PrivacyRequestComplete, "completed_at": now, "terminal_at": now, "capability_expires_at": now.Add(30 * 24 * time.Hour), "active_key": nil}).Error; err != nil {
			return err
		}
		if err := unscoped().Create(&AuditLog{ActorKind: "system", Action: "compliance.data_deletion_completed", EntityType: "privacy_request", EntityName: request.ID, Description: fmt.Sprintf("subject_id=%s request_id=%s state=%s deleted_accounts=1 anonymized_records=0", request.SubjectID, request.ID, PrivacyRequestComplete), Severity: AuditSeverityInfo, Category: AuditCategoryCompliance}).Error; err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		_ = MarkPrivacyRequestFailed(db, requestID, "deletion_failed", now)
		return err
	}
	if cleanupAvatar != nil && avatarFiles != "" && avatarFiles != "{}" {
		return cleanupAvatar(avatarOwnerID, avatarFiles)
	}
	return nil
}

// RunPrivacyRequest claims and executes one eligible request.
func RunPrivacyRequest(db *gorm.DB, exportRoot string, encryptionKey []byte, worker string, now time.Time, readAvatar func(uint, string) (map[string]string, error), cleanupAvatar func(uint, string) error) (bool, error) {
	request, err := ClaimPrivacyDataRequest(db, worker, now)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if request.Status == PrivacyRequestFailed {
		return true, nil
	}
	if request.Kind == PrivacyRequestDeletion {
		return true, ProcessPrivacyDeletion(db, request.ID, now, cleanupAvatar)
	}
	if request.Kind != PrivacyRequestExport {
		_ = MarkPrivacyRequestFailed(db, request.ID, "invalid_request_kind", now)
		return true, ErrPrivacyRequest
	}
	payload, err := BuildUserPrivacyExport(db, request.UserID)
	if err != nil {
		_ = MarkPrivacyRequestFailed(db, request.ID, "export_failed", now)
		return true, err
	}
	if readAvatar != nil {
		var user User
		if err := db.Select("avatar_files").First(&user, request.UserID).Error; err != nil {
			_ = MarkPrivacyRequestFailed(db, request.ID, "export_failed", now)
			return true, err
		}
		assets, err := readAvatar(request.UserID, user.AvatarFiles)
		if err != nil {
			_ = MarkPrivacyRequestFailed(db, request.ID, "export_failed", now)
			return true, err
		}
		payload["uploaded_profile_assets_content"] = assets
	}
	path, size, err := WriteEncryptedPrivacyExport(exportRoot, request.ID, encryptionKey, payload)
	if err != nil {
		_ = MarkPrivacyRequestFailed(db, request.ID, "export_failed", now)
		return true, err
	}
	if err := MarkPrivacyExportReady(db, request.ID, path, size, now); err != nil {
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return true, removeErr
		}
		_ = MarkPrivacyRequestFailed(db, request.ID, "export_failed", now)
		return true, err
	}
	request.Status = PrivacyRequestReady
	request.ExportSize = size
	_ = db.Create(&AuditLog{Action: "compliance.data_export_completed", EntityType: "privacy_request", EntityName: request.ID, Description: fmt.Sprintf("subject_id=%s request_id=%s state=%s size=%d", request.SubjectID, request.ID, PrivacyRequestReady, size), Severity: AuditSeverityInfo, Category: AuditCategoryCompliance}).Error
	return true, nil
}

// UserConsent is an append-only account consent decision.
type UserConsent struct {
	ID            string    `gorm:"primaryKey;size:36" json:"id"`
	UserID        uint      `gorm:"not null;index:idx_user_consents_user_time,priority:1" json:"-"`
	Category      string    `gorm:"not null;check:category IN ('essential','preferences','analytics');index:idx_user_consents_user_time,priority:2;size:32" json:"category"`
	Granted       bool      `gorm:"not null" json:"granted"`
	PolicyVersion string    `gorm:"not null;size:128" json:"policy_version"`
	Source        string    `gorm:"not null;check:source IN ('account_update','user_import','web_consent');size:32" json:"source"`
	OccurredAt    time.Time `gorm:"not null;index:idx_user_consents_user_time,priority:3" json:"occurred_at"`
	User          User      `gorm:"foreignKey:UserID;constraint:OnDelete:NO ACTION" json:"-"`
}

func (UserConsent) TableName() string { return "user_consents" }

// AppendUserConsentDecision appends the accepted optional categories and their audit events.
func AppendUserConsentDecision(db *gorm.DB, userID uint, decisions map[string]bool, policyVersion, source string, now time.Time) error {
	if userID == 0 || len(decisions) == 0 || source != "account_update" && source != "user_import" && source != "web_consent" || policyVersion == "" {
		return ErrPrivacyRequest
	}
	now = now.UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		for category, value := range decisions {
			if category != "preferences" && category != "analytics" {
				return ErrPrivacyRequest
			}
			row := UserConsent{ID: uuid.NewString(), UserID: userID, Category: category, Granted: value, PolicyVersion: policyVersion, Source: source, OccurredAt: now}
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
			action := "compliance.consent_updated"
			audit := AuditLog{UserID: userID, ActorKind: "user", ActorID: userID, Action: action, EntityType: "consent", EntityName: category, Description: fmt.Sprintf("category=%s value=%t policy_version=%s source=%s", category, value, policyVersion, source), IPAddress: "", Severity: AuditSeverityInfo, Category: AuditCategoryCompliance}
			if err := tx.Create(&audit).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// UserConsentHistory returns the latest value per category and append-only history.
func UserConsentHistory(db *gorm.DB, userID uint) (map[string]bool, []UserConsent, error) {
	if userID == 0 {
		return nil, nil, ErrPrivacyRequest
	}
	var history []UserConsent
	if err := db.Where("user_id = ?", userID).Order("occurred_at ASC, id ASC").Find(&history).Error; err != nil {
		return nil, nil, err
	}
	latest := map[string]bool{"essential": true, "preferences": false, "analytics": false}
	for _, item := range history {
		if item.Category == "preferences" || item.Category == "analytics" {
			latest[item.Category] = item.Granted
		}
	}
	return latest, history, nil
}
