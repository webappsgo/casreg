package model

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"gorm.io/gorm"
)

type ServerAdmin struct {
	Base
	Username                  string     `gorm:"uniqueIndex;not null" json:"username"`
	Email                     string     `gorm:"size:320" json:"email"`
	EmailVerified             bool       `gorm:"not null;default:false" json:"email_verified"`
	NotificationEmail         string     `gorm:"size:320" json:"-"`
	NotificationEmailVerified bool       `gorm:"not null;default:false" json:"-"`
	PasswordHash              string     `gorm:"not null" json:"-"`
	IdentitySource            string     `gorm:"not null;default:local;uniqueIndex:idx_admin_external_identity,priority:1,where:external_id <> ''" json:"-"`
	ExternalID                string     `gorm:"uniqueIndex:idx_admin_external_identity,priority:2,where:external_id <> ''" json:"-"`
	ExternalGroups            string     `gorm:"type:text;not null;default:'[]'" json:"-"`
	ExternalLastSync          *time.Time `json:"-"`
	IsPrimary                 bool       `gorm:"not null;default:false" json:"is_primary"`
	IsActive                  bool       `gorm:"not null;default:true" json:"is_active"`
	FailedLogins              int        `gorm:"not null;default:0" json:"-"`
	LockedUntil               *time.Time `json:"-"`
	LastLogin                 *time.Time `json:"last_login,omitempty"`
	PasswordChangedAt         *time.Time `json:"password_changed_at,omitempty"`
	MustChangePassword        bool       `gorm:"not null;default:false" json:"-"`
}

type AdminSession struct {
	Base
	AdminID               uint      `gorm:"not null;index" json:"admin_id"`
	TokenHash             string    `gorm:"uniqueIndex;not null" json:"-"`
	Source                string    `gorm:"not null;default:local;index" json:"source"`
	AuthMethod            string    `gorm:"not null;default:password" json:"auth_method"`
	SAMLNameID            string    `gorm:"size:512" json:"-"`
	SAMLSessionIndex      string    `gorm:"size:512" json:"-"`
	IPAddress             string    `gorm:"column:ip_address;not null;default:''" json:"ip_address"`
	UserAgent             string    `gorm:"column:user_agent;not null;default:''" json:"user_agent"`
	LastActive            time.Time `gorm:"column:last_active;not null;default:CURRENT_TIMESTAMP;index" json:"last_active"`
	ExpiresAt             time.Time `gorm:"not null;index" json:"expires_at"`
	MustChangePassword    bool      `gorm:"not null;default:false" json:"-"`
	TokenRevealCiphertext string    `gorm:"type:text" json:"-"`
}

func (a *ServerAdmin) SetPassword(password string) error {
	user := User{}
	if err := user.SetPassword(password); err != nil {
		return err
	}
	a.PasswordHash = user.PasswordHash
	return nil
}

func (a *ServerAdmin) CheckPassword(password string) error {
	user := User{PasswordHash: a.PasswordHash}
	if err := user.CheckPassword(password); err != nil {
		return err
	}
	a.PasswordHash = user.PasswordHash
	return nil
}

func HashSessionToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (s *AdminSession) IsValid(now time.Time) bool {
	return s.ID != 0 && s.ExpiresAt.After(now)
}

func (s *AdminSession) Revoke(db *gorm.DB) error {
	return db.Delete(s).Error
}
