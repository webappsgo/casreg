package model

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const PartialSessionTTL = 5 * time.Minute

var ErrPartialSession = errors.New("partial session is invalid or expired")

// PartialSession holds the account identity between password and second-factor checks.
type PartialSession struct {
	Base
	TokenHash  string    `gorm:"uniqueIndex;not null" json:"-"`
	UserType   string    `gorm:"not null;index:idx_partial_session_owner,priority:1" json:"-"`
	UserID     uint      `gorm:"not null;index:idx_partial_session_owner,priority:2" json:"-"`
	AuthMethod string    `gorm:"not null;default:password" json:"-"`
	ExpiresAt  time.Time `gorm:"not null;index" json:"-"`
}

// CreatePartialSession creates a five-minute, one-time login continuation token.
func CreatePartialSession(db *gorm.DB, userType string, userID uint) (string, error) {
	return CreatePartialSessionWithMethod(db, userType, userID, "password")
}

// CreatePartialSessionWithMethod creates a login continuation with its original credential method.
func CreatePartialSessionWithMethod(db *gorm.DB, userType string, userID uint, authMethod string) (string, error) {
	if (userType != "user" && userType != "server_admin") || userID == 0 {
		return "", ErrPartialSession
	}
	if authMethod != "password" && authMethod != "server_token" && !strings.HasPrefix(authMethod, "oidc:") && !strings.HasPrefix(authMethod, "ldap:") && !strings.HasPrefix(authMethod, "saml:") {
		return "", ErrPartialSession
	}
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(value)
	now := time.Now().UTC()
	session := PartialSession{TokenHash: HashToken(token), UserType: userType, UserID: userID, AuthMethod: authMethod, ExpiresAt: now.Add(PartialSessionTTL)}
	err := cleanModelDB(db).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&PartialSession{}).Where("user_type = ? AND user_id = ?", userType, userID).Delete(&PartialSession{}).Error; err != nil {
			return err
		}
		return tx.Create(&session).Error
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// ConsumePartialSession verifies a TOTP or recovery proof and consumes the token once.
func ConsumePartialSession(db *gorm.DB, token, factorType, proof string) (string, uint, string, error) {
	if token == "" || proof == "" || factorType != "totp" && factorType != "recovery_key" {
		return "", 0, "", ErrPartialSession
	}
	var userType string
	var userID uint
	var authMethod string
	err := cleanModelDB(db).Transaction(func(tx *gorm.DB) error {
		var session PartialSession
		if err := tx.Model(&PartialSession{}).Clauses(clause.Locking{Strength: "UPDATE"}).Where("token_hash = ?", HashToken(token)).First(&session).Error; err != nil {
			return ErrPartialSession
		}
		if !session.ExpiresAt.After(time.Now().UTC()) {
			return ErrPartialSession
		}
		switch session.UserType {
		case "user":
			var user User
			if err := tx.Model(&User{}).First(&user, session.UserID).Error; err != nil || !user.IsActive || user.IsLocked() || user.Status != "" && user.Status != "active" {
				return ErrPartialSession
			}
		case "server_admin":
			var admin ServerAdmin
			if err := tx.Model(&ServerAdmin{}).First(&admin, session.UserID).Error; err != nil || !admin.IsActive || admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) {
				return ErrPartialSession
			}
		default:
			return ErrPartialSession
		}
		valid := false
		if factorType == "totp" {
			valid = VerifyTOTPSecret(db, session.UserType, session.UserID, proof)
		} else {
			valid = ConsumeTOTPRecoveryKey(tx, session.UserType, session.UserID, proof)
		}
		if !valid {
			return ErrPartialSession
		}
		result := tx.Model(&PartialSession{}).Delete(&session)
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPartialSession
		}
		userType, userID = session.UserType, session.UserID
		authMethod = session.AuthMethod
		return nil
	})
	if err != nil {
		return "", 0, "", ErrPartialSession
	}
	return userType, userID, authMethod, nil
}

func ConsumePasskeyPartialSession(db *gorm.DB, token string) (string, uint, string, error) {
	if token == "" {
		return "", 0, "", ErrPartialSession
	}
	var session PartialSession
	err := cleanModelDB(db).Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&PartialSession{}).Clauses(clause.Locking{Strength: "UPDATE"}).Where("token_hash = ?", HashToken(token)).First(&session).Error; err != nil || !session.ExpiresAt.After(time.Now().UTC()) {
			return ErrPartialSession
		}
		switch session.UserType {
		case "user":
			var user User
			if err := tx.Model(&User{}).First(&user, session.UserID).Error; err != nil || !user.IsActive || user.IsLocked() || user.Status != "" && user.Status != "active" {
				return ErrPartialSession
			}
		case "server_admin":
			var admin ServerAdmin
			if err := tx.Model(&ServerAdmin{}).First(&admin, session.UserID).Error; err != nil || !admin.IsActive || admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) {
				return ErrPartialSession
			}
		default:
			return ErrPartialSession
		}
		result := tx.Model(&PartialSession{}).Delete(&session)
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPartialSession
		}
		return nil
	})
	if err != nil {
		return "", 0, "", ErrPartialSession
	}
	return session.UserType, session.UserID, session.AuthMethod, nil
}

// RecordPartialSessionFailure increments the resolved account's login-failure state.
func RecordPartialSessionFailure(db *gorm.DB, token string) error {
	if token == "" {
		return ErrPartialSession
	}
	return cleanModelDB(db).Transaction(func(tx *gorm.DB) error {
		var session PartialSession
		if err := tx.Model(&PartialSession{}).Where("token_hash = ? AND expires_at > ?", HashToken(token), time.Now().UTC()).First(&session).Error; err != nil {
			return ErrPartialSession
		}
		if session.UserType == "user" {
			var user User
			if err := tx.First(&user, session.UserID).Error; err != nil {
				return err
			}
			if err := user.IncrementFailedLogins(tx); err != nil {
				return err
			}
			return tx.Create(&UserActivity{UserID: user.ID, EventType: "login", OccurredAt: time.Now().UTC(), Result: "failure"}).Error
		}
		var admin ServerAdmin
		if err := tx.First(&admin, session.UserID).Error; err != nil {
			return err
		}
		admin.FailedLogins++
		if admin.FailedLogins >= 5 {
			lockedUntil := time.Now().UTC().Add(15 * time.Minute)
			admin.LockedUntil = &lockedUntil
		}
		return tx.Save(&admin).Error
	})
}
