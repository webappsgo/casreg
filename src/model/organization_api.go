package model

import "time"

// OrganizationEmailState keeps the active address until a pending address is
// verified. Verification tokens are stored only as SHA-256 hashes.
type OrganizationEmailState struct {
	ID             uint       `gorm:"primaryKey" json:"-"`
	OrganizationID uint       `gorm:"not null;uniqueIndex" json:"-"`
	Email          string     `gorm:"size:320" json:"email"`
	Verified       bool       `gorm:"not null;default:false" json:"verified"`
	PendingEmail   string     `gorm:"size:320" json:"pending_email"`
	RequestedByID  uint       `gorm:"not null;default:0;index" json:"-"`
	TokenHash      string     `gorm:"size:64;index" json:"-"`
	ExpiresAt      *time.Time `json:"-"`
	CreatedAt      time.Time  `json:"-"`
	UpdatedAt      time.Time  `json:"-"`
}

func (OrganizationEmailState) TableName() string { return "organization_emails" }
