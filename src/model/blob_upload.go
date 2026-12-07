package model

import "time"

type BlobUpload struct {
	ID           uint      `gorm:"primarykey" json:"id"`
	UUID         string    `gorm:"uniqueIndex;not null" json:"uuid"`
	RegistryID   uint      `gorm:"not null;index" json:"registry_id"`
	RepositoryID uint      `gorm:"not null;index" json:"repository_id"`
	UserID       uint      `gorm:"not null;index" json:"user_id"`
	Data         []byte    `gorm:"type:blob;not null" json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
