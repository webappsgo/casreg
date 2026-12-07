package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type RecoveryKey struct {
	ID        uint   `gorm:"primaryKey;autoIncrement"`
	UserType  string `gorm:"not null;index:idx_recovery_keys_user,priority:1"`
	UserID    uint   `gorm:"not null;index:idx_recovery_keys_user,priority:2"`
	SetID     string `gorm:"not null;index:idx_recovery_keys_user,priority:3"`
	KeyHash   string `gorm:"not null;uniqueIndex"`
	State     string `gorm:"not null;default:pending_ack;check:state IN ('pending_ack','active')"`
	UsedAt    *int64
	CreatedAt int64 `gorm:"not null"`
}

func (RecoveryKey) TableName() string { return "recovery_keys" }

type RecoveryAcknowledgement struct {
	IDHash         string `gorm:"primaryKey;size:64"`
	UserType       string `gorm:"not null"`
	UserID         uint   `gorm:"not null"`
	CredentialKind string `gorm:"not null;check:credential_kind IN ('totp','passkey')"`
	CredentialID   string `gorm:"not null"`
	SetID          string `gorm:"not null"`
	ExpiresAt      int64  `gorm:"not null"`
	UsedAt         *int64
}

func (RecoveryAcknowledgement) TableName() string { return "recovery_acknowledgements" }

func migrateLegacyRecoveryKeys(db *gorm.DB) error {
	var secrets []TOTPSecret
	if err := db.Find(&secrets).Error; err != nil {
		return err
	}
	for _, secret := range secrets {
		if secret.BackupCodes != "" {
			var hashes []string
			if err := json.Unmarshal([]byte(secret.BackupCodes), &hashes); err != nil {
				return err
			}
			for _, hash := range hashes {
				var found RecoveryKey
				if err := db.Where("user_type = ? AND user_id = ? AND key_hash = ?", secret.UserType, secret.UserID, hash).First(&found).Error; err == nil {
					continue
				} else if !errors.Is(err, gorm.ErrRecordNotFound) {
					return err
				}
				var set RecoveryKey
				if err := db.Where("user_type = ? AND user_id = ?", secret.UserType, secret.UserID).First(&set).Error; errors.Is(err, gorm.ErrRecordNotFound) {
					setID, err := newRecoverySetID()
					if err != nil {
						return err
					}
					state := "active"
					if secret.State == "pending_ack" {
						state = "pending_ack"
					}
					set = RecoveryKey{UserType: secret.UserType, UserID: secret.UserID, SetID: setID, State: state}
				} else if err != nil {
					return err
				}
				state := set.State
				if secret.State == "pending_ack" {
					state = "pending_ack"
				}
				if err := db.Create(&RecoveryKey{UserType: secret.UserType, UserID: secret.UserID, SetID: set.SetID, KeyHash: hash, State: state, CreatedAt: secret.CreatedAt.Unix()}).Error; err != nil {
					return err
				}
			}
		}
	}
	var legacy []TOTPRecoveryKey
	if err := db.Find(&legacy).Error; err != nil {
		return err
	}
	for _, old := range legacy {
		var existing RecoveryKey
		if err := db.Where("user_type = ? AND user_id = ? AND key_hash = ?", old.UserType, old.UserID, old.KeyHash).First(&existing).Error; err == nil {
			continue
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		var set RecoveryKey
		if err := db.Where("user_type = ? AND user_id = ?", old.UserType, old.UserID).First(&set).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			setID, err := newRecoverySetID()
			if err != nil {
				return err
			}
			set = RecoveryKey{UserType: old.UserType, UserID: old.UserID, SetID: setID, KeyHash: old.KeyHash, State: "active", CreatedAt: old.CreatedAt.Unix()}
			if old.UsedAt != nil {
				used := old.UsedAt.Unix()
				set.UsedAt = &used
			}
			if err := db.Create(&set).Error; err != nil {
				return err
			}
			continue
		} else if err != nil {
			return err
		}
		row := RecoveryKey{UserType: old.UserType, UserID: old.UserID, SetID: set.SetID, KeyHash: old.KeyHash, State: "active", CreatedAt: old.CreatedAt.Unix()}
		if old.UsedAt != nil {
			used := old.UsedAt.Unix()
			row.UsedAt = &used
		}
		if err := db.Create(&row).Error; err != nil {
			return err
		}
	}
	var enrollments []TOTPEnrollment
	if err := db.Where("verified_at IS NOT NULL AND acknowledgement_hash <> ''").Find(&enrollments).Error; err != nil {
		return err
	}
	for _, enrollment := range enrollments {
		var secret TOTPSecret
		if err := db.Where("user_type = ? AND user_id = ? AND state = ?", enrollment.UserType, enrollment.UserID, "pending_ack").First(&secret).Error; err != nil {
			continue
		}
		var hashes []string
		if err := json.Unmarshal([]byte(enrollment.RecoveryKeyHashes), &hashes); err != nil {
			return err
		}
		if len(hashes) == 0 {
			continue
		}
		setID, err := migratePendingSet(db, enrollment.UserType, enrollment.UserID, hashes, enrollment.UpdatedAt)
		if err != nil {
			return err
		}
		ack := RecoveryAcknowledgement{IDHash: enrollment.AcknowledgementHash, UserType: enrollment.UserType, UserID: enrollment.UserID, CredentialKind: "totp", CredentialID: strconv.FormatUint(uint64(secret.ID), 10), SetID: setID, ExpiresAt: enrollment.ExpiresAt.Unix()}
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&ack).Error; err != nil {
			return err
		}
	}
	var pendingPasskeys []PendingPasskey
	if err := db.Find(&pendingPasskeys).Error; err != nil {
		return err
	}
	for _, pending := range pendingPasskeys {
		var passkey Passkey
		if err := db.Where("user_type = ? AND user_id = ? AND state = ? AND pending_expires_at > ?", pending.UserType, pending.UserID, "pending_ack", time.Now().UTC().Unix()).First(&passkey).Error; err != nil {
			continue
		}
		var hashes []string
		if err := json.Unmarshal([]byte(pending.RecoveryKeyHashes), &hashes); err != nil {
			return err
		}
		if len(hashes) == 0 {
			continue
		}
		setID, err := migratePendingSet(db, pending.UserType, pending.UserID, hashes, pending.ExpiresAt.Add(-PendingPasskeyLifetime))
		if err != nil {
			return err
		}
		ack := RecoveryAcknowledgement{IDHash: pending.AcknowledgementHash, UserType: pending.UserType, UserID: pending.UserID, CredentialKind: "passkey", CredentialID: passkey.ID, SetID: setID, ExpiresAt: pending.ExpiresAt.Unix()}
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&ack).Error; err != nil {
			return err
		}
	}
	return nil
}

func migratePendingSet(db *gorm.DB, userType string, userID uint, hashes []string, created time.Time) (string, error) {
	setID, err := newRecoverySetID()
	if err != nil {
		return "", err
	}
	var first RecoveryKey
	for _, hash := range hashes {
		var existing RecoveryKey
		if err := db.Where("user_type = ? AND user_id = ? AND key_hash = ?", userType, userID, hash).First(&existing).Error; err == nil {
			if first.SetID == "" {
				first = existing
			}
			continue
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return "", err
		}
		if first.SetID != "" {
			setID = first.SetID
		}
		row := RecoveryKey{UserType: userType, UserID: userID, SetID: setID, KeyHash: hash, State: "pending_ack", CreatedAt: created.Unix()}
		if err := db.Create(&row).Error; err != nil {
			return "", err
		}
		if first.SetID == "" {
			first = row
		}
	}
	if first.SetID != "" {
		return first.SetID, nil
	}
	return setID, nil
}

func newRecoverySetID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func recoveryKeyHash(key string) string {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "-", ""))
	h := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(h[:])
}

func insertRecoverySet(tx *gorm.DB, userType string, userID uint, hashes []string, state string, setID string, now time.Time) error {
	rows := make([]RecoveryKey, 0, len(hashes))
	for _, hash := range hashes {
		rows = append(rows, RecoveryKey{UserType: userType, UserID: userID, SetID: setID, KeyHash: hash, State: state, CreatedAt: now.Unix()})
	}
	return tx.Create(&rows).Error
}

func consumeRecoveryKey(tx *gorm.DB, userType string, userID uint, key string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "-", ""))
	if normalized == "" {
		return false
	}
	now := time.Now().UTC().Unix()
	r := tx.Model(&RecoveryKey{}).Where("user_type = ? AND user_id = ? AND key_hash = ? AND state = ? AND used_at IS NULL", userType, userID, recoveryKeyHash(normalized), "active").Update("used_at", now)
	return r.Error == nil && r.RowsAffected == 1
}

func acknowledgeRecoverySet(tx *gorm.DB, userType string, userID uint, acknowledgementID, kind, credentialID string, now time.Time) (string, error) {
	if acknowledgementID == "" {
		return "", gorm.ErrRecordNotFound
	}
	h := sha256.Sum256([]byte(acknowledgementID))
	var ack RecoveryAcknowledgement
	if err := tx.Where("id_hash = ? AND user_type = ? AND user_id = ? AND credential_kind = ? AND credential_id = ? AND used_at IS NULL AND expires_at > ?", hex.EncodeToString(h[:]), userType, userID, kind, credentialID, now.Unix()).First(&ack).Error; err != nil {
		return "", gorm.ErrRecordNotFound
	}
	r := tx.Model(&RecoveryAcknowledgement{}).Where("id_hash = ? AND used_at IS NULL AND expires_at > ?", ack.IDHash, now.Unix()).Update("used_at", now.Unix())
	if r.Error != nil || r.RowsAffected != 1 {
		return "", gorm.ErrRecordNotFound
	}
	return ack.SetID, nil
}

func activateRecoverySet(tx *gorm.DB, userType string, userID uint, setID string) error {
	r := tx.Model(&RecoveryKey{}).Where("user_type = ? AND user_id = ? AND set_id = ? AND state = ? AND used_at IS NULL", userType, userID, setID, "pending_ack").Update("state", "active")
	if r.Error != nil {
		return r.Error
	}
	if r.RowsAffected != 10 {
		return gorm.ErrRecordNotFound
	}
	return tx.Where("user_type = ? AND user_id = ? AND set_id <> ?", userType, userID, setID).Delete(&RecoveryKey{}).Error
}
