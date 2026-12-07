package model

import "time"

// SecurityKeypair stores the public metadata for the project report key.
type SecurityKeypair struct {
	ID                  uint      `gorm:"primaryKey"`
	Fingerprint         string    `gorm:"size:40;not null;uniqueIndex"`
	CreatedAt           time.Time `gorm:"not null"`
	ExpiresAt           time.Time `gorm:"not null"`
	LastRotatedAt       *time.Time
	KeyserversPublished string `gorm:"type:text;not null;default:'[]'"`
	Revoked             bool   `gorm:"not null;default:false"`
	UpdatedAt           time.Time
}

func (SecurityKeypair) TableName() string { return "security_keypairs" }
