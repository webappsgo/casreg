package model

import (
	"context"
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
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

const (
	PrivacyRequestExport           = "export"
	PrivacyRequestDeletion         = "delete"
	PrivacyRequestQueued           = "queued"
	PrivacyRequestProcess          = "processing"
	PrivacyRequestReady            = "ready"
	PrivacyRequestFailed           = "failed"
	PrivacyRequestExpired          = "expired"
	PrivacyRequestComplete         = "completed"
	PrivacyRequestCancelled        = "cancelled"
	privacyDeletionOutboxBatchSize = 32
)

var ErrPrivacyRequest = errors.New("privacy request is unavailable")

type privacyUnixSecondsSerializer struct{}

func (privacyUnixSecondsSerializer) Scan(ctx context.Context, field *schema.Field, dst reflect.Value, dbValue interface{}) error {
	if dbValue == nil {
		if field.FieldType.Kind() == reflect.Pointer {
			return field.Set(ctx, dst, nil)
		}
		return field.Set(ctx, dst, time.Time{})
	}
	if value, ok := dbValue.(time.Time); ok {
		return field.Set(ctx, dst, value.UTC())
	}
	var raw string
	switch value := dbValue.(type) {
	case int64:
		return field.Set(ctx, dst, time.Unix(value, 0).UTC())
	case int:
		return field.Set(ctx, dst, time.Unix(int64(value), 0).UTC())
	case []byte:
		raw = string(value)
	case string:
		raw = value
	default:
		return fmt.Errorf("unsupported privacy timestamp value %T", dbValue)
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("parse privacy timestamp: %w", err)
	}
	return field.Set(ctx, dst, time.Unix(seconds, 0).UTC())
}

func (privacyUnixSecondsSerializer) Value(_ context.Context, _ *schema.Field, _ reflect.Value, fieldValue interface{}) (interface{}, error) {
	switch value := fieldValue.(type) {
	case time.Time:
		if value.IsZero() {
			return nil, nil
		}
		return value.UTC().Unix(), nil
	case *time.Time:
		if value == nil || value.IsZero() {
			return nil, nil
		}
		return value.UTC().Unix(), nil
	default:
		return nil, fmt.Errorf("unsupported privacy timestamp type %T", fieldValue)
	}
}

func init() {
	schema.RegisterSerializer("privacy_unix_seconds", privacyUnixSecondsSerializer{})
}

// PrivacyDataRequest tracks an account-owned export or deletion operation.
type PrivacyDataRequest struct {
	ID                  string     `gorm:"primaryKey;size:36" json:"id"`
	UserID              uint       `gorm:"index:idx_privacy_requests_user,priority:1" json:"-"`
	SubjectID           string     `gorm:"column:subject_ref;not null;size:36" json:"-"`
	Kind                string     `gorm:"not null;size:16;check:kind IN ('export','delete')" json:"kind"`
	Status              string     `gorm:"not null;size:16;check:status IN ('queued','processing','ready','completed','failed','cancelled','expired');index:idx_privacy_requests_claim,priority:1" json:"status"`
	ActiveKey           *string    `gorm:"column:active_key;not null;uniqueIndex" json:"-"`
	Attempts            int        `gorm:"not null;default:0" json:"attempts"`
	ClaimedAt           *time.Time `gorm:"type:integer;serializer:privacy_unix_seconds" json:"claimed_at,omitempty"`
	ClaimedBy           string     `gorm:"size:128" json:"-"`
	ErrorCode           string     `gorm:"size:64" json:"error_code,omitempty"`
	ExportPath          string     `gorm:"column:file_path;size:4096" json:"-"`
	ExportSize          int64      `gorm:"column:file_size" json:"export_size,omitempty"`
	NotBefore           *time.Time `gorm:"column:run_after;not null;type:integer;serializer:privacy_unix_seconds;index:idx_privacy_requests_claim,priority:2" json:"not_before,omitempty"`
	CapabilityHash      *string    `gorm:"column:status_hash;size:64" json:"-"`
	CapabilityExpiresAt *time.Time `gorm:"column:status_expires_at;type:integer;serializer:privacy_unix_seconds" json:"-"`
	CapabilityUsedAt    *time.Time `gorm:"column:status_used_at;type:integer;serializer:privacy_unix_seconds" json:"-"`
	CreatedAt           time.Time  `gorm:"not null;type:integer;serializer:privacy_unix_seconds;index:idx_privacy_requests_user,priority:2" json:"created_at"`
	UpdatedAt           int64      `gorm:"not null;autoUpdateTime" json:"-"`
	CompletedAt         *time.Time `gorm:"column:finished_at;type:integer;serializer:privacy_unix_seconds" json:"completed_at,omitempty"`
	TerminalAt          *time.Time `gorm:"-" json:"terminal_at,omitempty"`
	ExportReadyAt       *time.Time `gorm:"-" json:"export_ready_at,omitempty"`
	ExportExpiresAt     *time.Time `gorm:"-" json:"export_expires_at,omitempty"`
}

func (PrivacyDataRequest) TableName() string { return "privacy_requests" }

func (request *PrivacyDataRequest) BeforeCreate(tx *gorm.DB) error {
	return request.BeforeSave(tx)
}

func (request *PrivacyDataRequest) BeforeSave(*gorm.DB) error {
	if request.SubjectID == "" {
		request.SubjectID = uuid.NewString()
	}
	if request.CreatedAt.IsZero() {
		request.CreatedAt = time.Now().UTC()
	}
	if request.NotBefore == nil {
		runAfter := request.CreatedAt
		request.NotBefore = &runAfter
	}
	if request.UpdatedAt == 0 {
		request.UpdatedAt = request.CreatedAt.UTC().Unix()
	}
	if request.ActiveKey == nil {
		key := privacyRequestActiveKey(request.SubjectID, request.Kind)
		if privacyRequestKeyIsTerminal(request.Status) {
			key = privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
		}
		request.ActiveKey = &key
	}
	return nil
}

func (request *PrivacyDataRequest) AfterFind(*gorm.DB) error {
	if request.CompletedAt == nil {
		return nil
	}
	if terminalPrivacyRequestStatus(request.Status) {
		terminalAt := *request.CompletedAt
		request.TerminalAt = &terminalAt
	}
	if request.Status == PrivacyRequestReady {
		readyAt := *request.CompletedAt
		expiresAt := readyAt.Add(7 * 24 * time.Hour)
		request.ExportReadyAt = &readyAt
		request.ExportExpiresAt = &expiresAt
	}
	return nil
}

func terminalPrivacyRequestStatus(status string) bool {
	return status == PrivacyRequestComplete || status == PrivacyRequestFailed || status == PrivacyRequestCancelled || status == PrivacyRequestExpired
}

func privacyRequestKeyIsTerminal(status string) bool {
	return status != PrivacyRequestQueued && status != PrivacyRequestProcess
}

func privacyRequestTerminalKey(subjectRef, kind, requestID string) string {
	return subjectRef + ":" + kind + ":" + requestID
}

// PrivacySubject maps one opaque subject reference to its account until deletion.
type PrivacySubject struct {
	SubjectRef string `gorm:"primaryKey;column:subject_ref;size:36"`
	UserID     uint   `gorm:"not null;uniqueIndex;column:user_id"`
	CreatedAt  int64  `gorm:"not null;column:created_at"`
}

type PrivacyDeletionOutbox struct {
	ID        string `gorm:"primaryKey;size:36"`
	RequestID string `gorm:"not null;index:idx_privacy_deletion_outbox_request"`
	Action    string `gorm:"not null;size:64"`
	Payload   string `gorm:"not null;type:text"`
	Status    string `gorm:"not null;size:16;index:idx_privacy_deletion_outbox_claim"`
	Attempts  int    `gorm:"not null;default:0"`
	RunAfter  int64  `gorm:"not null;index:idx_privacy_deletion_outbox_claim"`
	ClaimedAt int64
	ClaimedBy string `gorm:"size:128"`
	ErrorCode string `gorm:"size:64"`
	CreatedAt int64  `gorm:"not null"`
	UpdatedAt int64  `gorm:"not null"`
}

func (PrivacyDeletionOutbox) TableName() string { return "privacy_deletion_outbox" }

type privacyAvatarCleanup struct {
	OwnerID uint   `json:"owner_id"`
	Files   string `json:"files"`
}

type privacyAttachmentCleanup struct {
	TicketID uint   `json:"ticket_id"`
	Digest   string `json:"digest"`
}

// TableName pins the subject mapping to the users database schema.
func (PrivacySubject) TableName() string { return "privacy_subjects" }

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
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ? AND kind = ? AND status IN ?", userID, kind, []string{PrivacyRequestQueued, PrivacyRequestProcess}).Order("created_at DESC").First(&request).Error
		if err == nil {
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		subjectID, err := privacySubjectForUser(tx, userID, now)
		if err != nil {
			return err
		}
		activeKey := privacyRequestActiveKey(subjectID, kind)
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
			capabilityHashText := hex.EncodeToString(capabilityHash[:])
			request.CapabilityHash = &capabilityHashText
		}
		if err := tx.Create(&request).Error; err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) || strings.Contains(strings.ToLower(err.Error()), "unique constraint") || strings.Contains(strings.ToLower(err.Error()), "duplicate key") {
			if findErr := db.Where("user_id = ? AND kind = ? AND status IN ?", userID, kind, []string{PrivacyRequestQueued, PrivacyRequestProcess}).Order("created_at DESC").First(&request).Error; findErr == nil {
				return request, "", false, nil
			}
		}
		return PrivacyDataRequest{}, "", false, err
	}
	return request, capability, created, nil
}

func privacySubjectForUser(tx *gorm.DB, userID uint, now time.Time) (string, error) {
	var subject PrivacySubject
	err := tx.Where("user_id = ?", userID).First(&subject).Error
	if err == nil {
		return subject.SubjectRef, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return "", err
	}
	subject = PrivacySubject{SubjectRef: uuid.NewString(), UserID: userID, CreatedAt: now.Unix()}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&subject).Error; err != nil {
		return "", err
	}
	if err := tx.Where("user_id = ?", userID).First(&subject).Error; err != nil {
		return "", err
	}
	return subject.SubjectRef, nil
}

func privacyRequestActiveKey(subjectRef, kind string) string {
	return subjectRef + ":" + kind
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
	var request PrivacyDataRequest
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ? AND id = ? AND kind = ? AND status = ? AND run_after > ?", userID, requestID, PrivacyRequestDeletion, PrivacyRequestQueued, now.Unix()).First(&request).Error; err != nil {
			return ErrPrivacyRequest
		}
		activeKey := privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
		result := tx.Model(&request).Updates(map[string]any{"status": PrivacyRequestCancelled, "finished_at": now.Unix(), "status_expires_at": now.Add(30 * 24 * time.Hour).Unix(), "active_key": activeKey})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPrivacyRequest
		}
		return nil
	})
	if err != nil {
		return ErrPrivacyRequest
	}
	return nil
}

// SetDeletionStatusCapabilityExpiry stores only the terminal-status expiry time.
func SetDeletionStatusCapabilityExpiry(db *gorm.DB, requestID string, expiresAt time.Time) error {
	if !isUUID(requestID) || !expiresAt.After(time.Now().UTC()) {
		return ErrPrivacyRequest
	}
	result := db.Model(&PrivacyDataRequest{}).Where("id = ? AND kind = ? AND status_hash <> ''", requestID, PrivacyRequestDeletion).Update("status_expires_at", expiresAt.UTC().Unix())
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
		result := tx.Model(&PrivacyDataRequest{}).Where("id = ? AND kind = ? AND status_hash = ? AND status_expires_at > ? AND status_used_at IS NULL AND status IN ?", requestID, PrivacyRequestDeletion, hex.EncodeToString(hash[:]), now.Unix(), []string{PrivacyRequestComplete, PrivacyRequestFailed, PrivacyRequestCancelled}).Updates(map[string]any{"status_used_at": now.Unix()})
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
		query := tx.Where("status = ? AND run_after <= ?", PrivacyRequestQueued, now.Unix()).Order("created_at ASC").First(&request)
		if errors.Is(query.Error, gorm.ErrRecordNotFound) {
			query = tx.Where("status = ? AND claimed_at < ?", PrivacyRequestProcess, now.Add(-15*time.Minute).Unix()).Order("claimed_at ASC")
			if tx.Migrator().HasTable(&PrivacyDeletionOutbox{}) {
				query = query.Where("id NOT IN (?)", tx.Model(&PrivacyDeletionOutbox{}).Select("request_id"))
			}
			query = query.First(&request)
		}
		if query.Error != nil {
			return query.Error
		}
		if request.Status == PrivacyRequestProcess && request.Attempts >= 3 {
			request.Status = PrivacyRequestFailed
			request.ErrorCode = "worker_lost"
			request.TerminalAt = &now
			activeKey := privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
			if err := tx.Model(&request).Updates(map[string]any{"status": request.Status, "error_code": request.ErrorCode, "finished_at": now.Unix(), "status_expires_at": now.Add(30 * 24 * time.Hour).Unix(), "active_key": activeKey}).Error; err != nil {
				return err
			}
			return tx.Where("id = ?", request.ID).First(&request).Error
		}
		result := tx.Model(&PrivacyDataRequest{}).Where("id = ? AND status IN ?", request.ID, []string{PrivacyRequestQueued, PrivacyRequestProcess}).Updates(map[string]any{"status": PrivacyRequestProcess, "claimed_at": now.Unix(), "claimed_by": worker, "attempts": gorm.Expr("attempts + 1")})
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
	var request PrivacyDataRequest
	if err := db.Where("id = ? AND kind = ? AND status = ?", requestID, PrivacyRequestExport, PrivacyRequestProcess).First(&request).Error; err != nil {
		return fmt.Errorf("mark export ready: %w", ErrPrivacyRequest)
	}
	activeKey := privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
	result := db.Model(&PrivacyDataRequest{}).Where("id = ? AND kind = ? AND status = ?", requestID, PrivacyRequestExport, PrivacyRequestProcess).Updates(map[string]any{"status": PrivacyRequestReady, "file_path": filePath, "file_size": size, "finished_at": now.Unix(), "active_key": activeKey})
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
	var request PrivacyDataRequest
	if err := db.Where("id = ? AND status = ?", requestID, PrivacyRequestProcess).First(&request).Error; err != nil {
		return ErrPrivacyRequest
	}
	activeKey := privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
	result := db.Model(&PrivacyDataRequest{}).Where("id = ? AND status = ?", requestID, PrivacyRequestProcess).Updates(map[string]any{"status": PrivacyRequestFailed, "error_code": code, "finished_at": now.Unix(), "status_expires_at": now.Add(30 * 24 * time.Hour).Unix(), "active_key": activeKey})
	if result.Error != nil || result.RowsAffected != 1 {
		return ErrPrivacyRequest
	}
	return nil
}

// CleanupPrivacyRequests expires export files and purges terminal metadata after retention.
func CleanupPrivacyRequests(db *gorm.DB, now time.Time) error {
	now = now.UTC()
	var expired []PrivacyDataRequest
	if err := db.Where("status = ? AND finished_at <= ?", PrivacyRequestReady, now.Add(-7*24*time.Hour).Unix()).Find(&expired).Error; err != nil {
		return err
	}
	for _, request := range expired {
		if request.ExportPath != "" {
			if err := os.Remove(request.ExportPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		activeKey := privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
		if err := db.Model(&request).Updates(map[string]any{"status": PrivacyRequestExpired, "file_path": "", "finished_at": now.Unix(), "status_expires_at": now.Add(30 * 24 * time.Hour).Unix(), "active_key": activeKey}).Error; err != nil {
			return err
		}
	}
	return db.Where("status IN ? AND finished_at < ?", []string{PrivacyRequestComplete, PrivacyRequestFailed, PrivacyRequestCancelled, PrivacyRequestExpired}, now.Add(-30*24*time.Hour).Unix()).Delete(&PrivacyDataRequest{}).Error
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

// ProcessPrivacyDeletion removes account data and queues external cleanup atomically.
func ProcessPrivacyDeletion(db *gorm.DB, requestID string, now time.Time, cleanupAvatar, cleanupAttachment func(uint, string) error) error {
	if !isUUID(requestID) {
		return ErrPrivacyRequest
	}
	now = now.UTC()
	avatarFiles := ""
	avatarOwnerID := uint(0)
	var attachmentCleanup []privacyAttachmentCleanup
	err := db.Transaction(func(tx *gorm.DB) error {
		var request PrivacyDataRequest
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND kind = ? AND status = ? AND run_after <= ?", requestID, PrivacyRequestDeletion, PrivacyRequestProcess, now.Unix()).First(&request).Error; err != nil {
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
		if unscoped().Migrator().HasTable(&TicketAttachment{}) {
			attachmentQuery := unscoped().Model(&TicketAttachment{}).Where("owner_id = ?", request.UserID)
			if len(ownedTickets) > 0 {
				attachmentQuery = attachmentQuery.Or("ticket_id IN ?", ownedTickets)
			}
			var attachments []TicketAttachment
			if err := attachmentQuery.Order("id ASC").Find(&attachments).Error; err != nil {
				return err
			}
			for _, attachment := range attachments {
				if attachment.TicketID == 0 || attachment.Digest == "" {
					return fmt.Errorf("invalid privacy attachment cleanup metadata")
				}
				attachmentCleanup = append(attachmentCleanup, privacyAttachmentCleanup{TicketID: attachment.TicketID, Digest: attachment.Digest})
			}
			if len(attachments) > 0 {
				attachmentIDs := make([]uint, 0, len(attachments))
				for _, attachment := range attachments {
					attachmentIDs = append(attachmentIDs, attachment.ID)
				}
				if err := unscoped().Where("id IN ?", attachmentIDs).Delete(&TicketAttachment{}).Error; err != nil {
					return err
				}
			}
		}
		if len(ownedTickets) > 0 {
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
		if err := deleteRegisteredPrivacyRows(unscoped(), request.UserID); err != nil {
			return err
		}
		if err := unscoped().Delete(&user).Error; err != nil {
			return err
		}
		if err := unscoped().Where("user_id = ?", request.UserID).Delete(&PrivacySubject{}).Error; err != nil {
			return err
		}
		for _, attachment := range attachmentCleanup {
			payload, err := json.Marshal(attachment)
			if err != nil {
				return err
			}
			outbox := PrivacyDeletionOutbox{
				ID: uuid.NewString(), RequestID: request.ID, Action: "ticket_attachment_cleanup",
				Payload: string(payload), Status: "queued", RunAfter: now.Unix(),
				CreatedAt: now.Unix(), UpdatedAt: now.Unix(),
			}
			if err := unscoped().Create(&outbox).Error; err != nil {
				return err
			}
		}
		avatarCleanups, err := privacyAvatarCleanupPayloads(avatarOwnerID, avatarFiles)
		if err != nil {
			return err
		}
		for _, cleanup := range avatarCleanups {
			payload, err := json.Marshal(cleanup)
			if err != nil {
				return err
			}
			outbox := PrivacyDeletionOutbox{
				ID: uuid.NewString(), RequestID: request.ID, Action: "avatar_cleanup",
				Payload: string(payload), Status: "queued", RunAfter: now.Unix(),
				CreatedAt: now.Unix(), UpdatedAt: now.Unix(),
			}
			if err := unscoped().Create(&outbox).Error; err != nil {
				return err
			}
		}
		if len(attachmentCleanup) > 0 || len(avatarCleanups) > 0 {
			return nil
		}
		return completePrivacyDeletionRequest(unscoped(), request.ID, now)
	})
	if err != nil {
		_ = MarkPrivacyRequestFailed(db, requestID, "deletion_failed", now)
		return err
	}
	if (avatarFiles == "" || avatarFiles == "{}") && len(attachmentCleanup) == 0 {
		return nil
	}
	_, err = DrainPrivacyDeletionOutbox(db, requestID, "privacy-request", now, cleanupAvatar, cleanupAttachment)
	return err
}

func privacyAvatarCleanupPayloads(ownerID uint, raw string) ([]privacyAvatarCleanup, error) {
	if ownerID == 0 || raw == "" || raw == "{}" {
		return nil, nil
	}
	var variants map[string]struct {
		Digest      string `json:"digest"`
		ContentType string `json:"content_type"`
	}
	if err := json.Unmarshal([]byte(raw), &variants); err != nil {
		return []privacyAvatarCleanup{{OwnerID: ownerID, Files: raw}}, nil
	}
	seen := make(map[string]bool, len(variants))
	cleanups := make([]privacyAvatarCleanup, 0, len(variants))
	for name, variant := range variants {
		if variant.Digest != "" && seen[variant.Digest] {
			continue
		}
		files, err := json.Marshal(map[string]any{name: map[string]string{
			"digest": variant.Digest, "content_type": variant.ContentType,
		}})
		if err != nil {
			return nil, err
		}
		cleanups = append(cleanups, privacyAvatarCleanup{OwnerID: ownerID, Files: string(files)})
		if variant.Digest != "" {
			seen[variant.Digest] = true
		}
	}
	return cleanups, nil
}

func deleteRegisteredPrivacyRows(tx *gorm.DB, userID uint) error {
	for _, entry := range PrivacyOwnershipRegistry() {
		if entry.Store != PrivacyStoreUsers {
			continue
		}
		if entry.Exemption != "" {
			continue
		}
		if err := deleteRegisteredPrivacyRow(tx, userID, entry); err != nil {
			return err
		}
	}
	return nil
}

func deleteRegisteredPrivacyRow(tx *gorm.DB, userID uint, entry PrivacyOwnershipEntry) error {
	if !tx.Migrator().HasTable(entry.Table) || !tx.Migrator().HasColumn(entry.Table, entry.OwnerColumn) {
		return nil
	}
	query := tx.Session(&gorm.Session{NewDB: true}).Table(entry.Table).Where(clause.Eq{Column: clause.Column{Name: entry.OwnerColumn}, Value: userID})
	switch entry.CleanupAction {
	case "delete_rows", "delete_membership_rows", "delete_participant_rows", "delete_ticket_rows", "delete_ticket_comment_rows":
		if err := query.Delete(map[string]any{}).Error; err != nil {
			return fmt.Errorf("delete registered privacy table %s: %w", entry.Table, err)
		}
		return nil
	case "delete_user_type_rows", "delete_completed_user_transactions":
		if !tx.Migrator().HasColumn(entry.Table, "user_type") {
			return fmt.Errorf("privacy registry action %q requires %s.user_type", entry.CleanupAction, entry.Table)
		}
		query = query.Where(clause.Eq{Column: clause.Column{Name: "user_type"}, Value: "user"})
		if err := query.Delete(map[string]any{}).Error; err != nil {
			return fmt.Errorf("delete registered privacy table %s: %w", entry.Table, err)
		}
		return nil
	case "delete_personal_responses":
		if !tx.Migrator().HasColumn(entry.Table, "scope") {
			return fmt.Errorf("privacy registry action %q requires %s.scope", entry.CleanupAction, entry.Table)
		}
		query = query.Where(clause.Eq{Column: clause.Column{Name: "scope"}, Value: "personal"})
		if err := query.Delete(map[string]any{}).Error; err != nil {
			return fmt.Errorf("delete registered privacy table %s: %w", entry.Table, err)
		}
		return nil
	case "delete_user_row", "delete_user_owned_registry_tree", "delete_subject_mapping":
		return nil
	case "expire_terminal_request_metadata", "drain_before_request_completion", "delete_attachment_files":
		return nil
	case "outbox:delete_external_identity_account_type_user", "anonymize_or_delete_owned_issue", "delete_authored_article":
		return nil
	default:
		return fmt.Errorf("privacy registry action %q is not implemented", entry.CleanupAction)
	}
}

// DrainPrivacyDeletionOutbox retries external cleanup idempotently before completing deletion.
func DrainPrivacyDeletionOutbox(db *gorm.DB, requestID, worker string, now time.Time, cleanupAvatar, cleanupAttachment func(uint, string) error) (bool, error) {
	if db == nil {
		return false, ErrPrivacyRequest
	}
	if !db.Migrator().HasTable(&PrivacyDeletionOutbox{}) {
		return false, nil
	}
	now = now.UTC()
	handled := false
	for processed := 0; processed < privacyDeletionOutboxBatchSize; processed++ {
		var outbox PrivacyDeletionOutbox
		claimErr := db.Transaction(func(tx *gorm.DB) error {
			query := tx.Where("(status = ? AND run_after <= ?) OR (status = ? AND claimed_at < ?)", "queued", now.Unix(), "processing", now.Add(-15*time.Minute).Unix())
			if requestID != "" {
				query = query.Where("request_id = ?", requestID)
			}
			if err := query.Order("created_at ASC, id ASC").First(&outbox).Error; err != nil {
				return err
			}
			result := tx.Model(&PrivacyDeletionOutbox{}).Where("id = ? AND ((status = ? AND run_after <= ?) OR (status = ? AND claimed_at < ?))", outbox.ID, "queued", now.Unix(), "processing", now.Add(-15*time.Minute).Unix()).Updates(map[string]any{"status": "processing", "claimed_at": now.Unix(), "claimed_by": worker, "updated_at": now.Unix()})
			if result.Error != nil || result.RowsAffected != 1 {
				return ErrPrivacyRequest
			}
			return nil
		})
		if errors.Is(claimErr, gorm.ErrRecordNotFound) {
			break
		}
		if claimErr != nil {
			return handled, claimErr
		}
		handled = true
		var cleanup func() error
		switch outbox.Action {
		case "avatar_cleanup":
			var payload privacyAvatarCleanup
			if json.Unmarshal([]byte(outbox.Payload), &payload) != nil || payload.OwnerID == 0 || payload.Files == "" {
				if err := retryPrivacyDeletionOutbox(db, outbox.ID, now, "invalid_cleanup_payload"); err != nil {
					return handled, err
				}
				return handled, ErrPrivacyRequest
			}
			if cleanupAvatar != nil {
				cleanup = func() error { return cleanupAvatar(payload.OwnerID, payload.Files) }
			}
		case "ticket_attachment_cleanup":
			var payload privacyAttachmentCleanup
			if json.Unmarshal([]byte(outbox.Payload), &payload) != nil || payload.TicketID == 0 || payload.Digest == "" {
				if err := retryPrivacyDeletionOutbox(db, outbox.ID, now, "invalid_cleanup_payload"); err != nil {
					return handled, err
				}
				return handled, ErrPrivacyRequest
			}
			if cleanupAttachment != nil {
				cleanup = func() error { return cleanupAttachment(payload.TicketID, payload.Digest) }
			}
		default:
			if err := retryPrivacyDeletionOutbox(db, outbox.ID, now, "invalid_cleanup_action"); err != nil {
				return handled, err
			}
			return handled, ErrPrivacyRequest
		}
		if cleanup == nil {
			if err := retryPrivacyDeletionOutbox(db, outbox.ID, now, "external_cleanup_unavailable"); err != nil {
				return handled, err
			}
			return handled, errors.New("privacy external cleanup unavailable")
		}
		if err := cleanup(); err != nil {
			if updateErr := retryPrivacyDeletionOutbox(db, outbox.ID, now, "external_cleanup_failed"); updateErr != nil {
				return handled, updateErr
			}
			return handled, errors.New("privacy external cleanup failed")
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("id = ? AND status = ?", outbox.ID, "processing").Delete(&PrivacyDeletionOutbox{}).Error; err != nil {
				return err
			}
			var remaining int64
			if err := tx.Model(&PrivacyDeletionOutbox{}).Where("request_id = ?", outbox.RequestID).Count(&remaining).Error; err != nil {
				return err
			}
			if remaining != 0 {
				return nil
			}
			var userID uint
			if err := tx.Model(&PrivacyDataRequest{}).Select("user_id").Where("id = ? AND status = ?", outbox.RequestID, PrivacyRequestProcess).Scan(&userID).Error; err != nil {
				return err
			}
			var userCount int64
			if err := tx.Model(&User{}).Where("id = ?", userID).Count(&userCount).Error; err != nil {
				return err
			}
			if userCount != 0 {
				return nil
			}
			return completePrivacyDeletionRequest(tx, outbox.RequestID, now)
		}); err != nil {
			return handled, err
		}
	}
	return handled, nil
}

func retryPrivacyDeletionOutbox(db *gorm.DB, outboxID string, now time.Time, code string) error {
	var outbox PrivacyDeletionOutbox
	if err := db.First(&outbox, "id = ?", outboxID).Error; err != nil {
		return err
	}
	attempts := outbox.Attempts + 1
	backoff := time.Minute * time.Duration(1<<min(attempts-1, 10))
	if backoff > 24*time.Hour {
		backoff = 24 * time.Hour
	}
	return db.Model(&PrivacyDeletionOutbox{}).Where("id = ?", outboxID).Updates(map[string]any{
		"status": "queued", "attempts": attempts, "run_after": now.UTC().Add(backoff).Unix(),
		"claimed_at": 0, "claimed_by": "", "error_code": code, "updated_at": now.UTC().Unix(),
	}).Error
}

func completePrivacyDeletionRequest(tx *gorm.DB, requestID string, now time.Time) error {
	var request PrivacyDataRequest
	if err := tx.Where("id = ? AND kind = ? AND status = ?", requestID, PrivacyRequestDeletion, PrivacyRequestProcess).First(&request).Error; err != nil {
		return err
	}
	activeKey := privacyRequestTerminalKey(request.SubjectID, request.Kind, request.ID)
	result := tx.Model(&PrivacyDataRequest{}).Where("id = ? AND status = ?", requestID, PrivacyRequestProcess).Updates(map[string]any{
		"user_id": nil, "status": PrivacyRequestComplete, "finished_at": now.Unix(),
		"status_expires_at": now.Add(30 * 24 * time.Hour).Unix(), "active_key": activeKey,
	})
	if result.Error != nil || result.RowsAffected != 1 {
		return ErrPrivacyRequest
	}
	return tx.Create(&AuditLog{ActorKind: "system", Action: "compliance.data_deletion_completed", EntityType: "privacy_request", EntityName: request.ID, Description: fmt.Sprintf("subject_id=%s request_id=%s state=%s deleted_accounts=1 anonymized_records=0", request.SubjectID, request.ID, PrivacyRequestComplete), Severity: AuditSeverityInfo, Category: AuditCategoryCompliance}).Error
}

// RunPrivacyRequest claims and executes one eligible request.
func RunPrivacyRequest(db *gorm.DB, exportRoot string, encryptionKey []byte, worker string, now time.Time, readAvatar func(uint, string) (map[string]string, error), cleanupAvatar, cleanupAttachment func(uint, string) error) (bool, error) {
	handled, err := DrainPrivacyDeletionOutbox(db, "", worker, now, cleanupAvatar, cleanupAttachment)
	if err != nil || handled {
		return handled, err
	}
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
		return true, ProcessPrivacyDeletion(db, request.ID, now, cleanupAvatar, cleanupAttachment)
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
