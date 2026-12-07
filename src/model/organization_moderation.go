package model

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"gorm.io/gorm"
)

// OrganizationModerationState stores lifecycle metadata separately so upgrades
// can add moderation state without rewriting existing organization records.
type OrganizationModerationState struct {
	ID             uint       `gorm:"primaryKey" json:"-"`
	OrganizationID uint       `gorm:"not null;uniqueIndex" json:"-"`
	Status         string     `gorm:"not null;default:active;size:16;index" json:"status"`
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	DisabledBy     uint       `json:"disabled_by,omitempty"`
	DeletedAt      *time.Time `json:"deleted_at,omitempty"`
	PurgeAfter     *time.Time `json:"purge_after,omitempty"`
	CreatedAt      time.Time  `json:"-"`
	UpdatedAt      time.Time  `json:"-"`
}

func (OrganizationModerationState) TableName() string { return "organization_moderation_states" }

// OrganizationCreationCode is a one-use code for invite-mode organization
// creation. Only the SHA-256 digest is stored.
type OrganizationCreationCode struct {
	ID        uint       `gorm:"primaryKey" json:"id"`
	Label     string     `gorm:"size:80" json:"label"`
	CodeHash  string     `gorm:"not null;uniqueIndex;size:64" json:"-"`
	ExpiresAt time.Time  `gorm:"not null;index" json:"expires_at"`
	UsedAt    *time.Time `gorm:"index" json:"-"`
	RevokedAt *time.Time `gorm:"index" json:"-"`
	CreatedBy uint       `gorm:"not null" json:"-"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"-"`
}

func (OrganizationCreationCode) TableName() string { return "organization_creation_codes" }

// Status reports the code's lifecycle state at the supplied time.
func (code OrganizationCreationCode) Status(now time.Time) string {
	switch {
	case code.RevokedAt != nil:
		return "revoked"
	case code.UsedAt != nil:
		return "used"
	case !code.ExpiresAt.After(now):
		return "expired"
	default:
		return "active"
	}
}

// HashOrganizationCreationCode returns the lowercase SHA-256 digest used for
// indexed lookup without retaining the one-time secret.
func HashOrganizationCreationCode(code string) string {
	digest := sha256.Sum256([]byte(code))
	return hex.EncodeToString(digest[:])
}

func (code *OrganizationCreationCode) BeforeCreate(*gorm.DB) error {
	if code.CodeHash == "" || code.ExpiresAt.IsZero() || code.CreatedBy == 0 {
		return gorm.ErrInvalidData
	}
	return nil
}
