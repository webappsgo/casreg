package model

import "time"

// StorageGarbageCollection stores one manual storage cleanup operation.
type StorageGarbageCollection struct {
	ID             string     `gorm:"primaryKey;size:36" json:"id"`
	RequestedBy    uint       `gorm:"not null;index" json:"requested_by"`
	Status         string     `gorm:"not null;size:16;index" json:"status"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	ScannedBlobs   int64      `gorm:"not null;default:0" json:"scanned_blobs"`
	DeletedBlobs   int64      `gorm:"not null;default:0" json:"deleted_blobs"`
	ReclaimedBytes int64      `gorm:"not null;default:0" json:"reclaimed_bytes"`
	Error          string     `gorm:"type:text" json:"error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// TableName returns the canonical table name.
func (StorageGarbageCollection) TableName() string { return "storage_garbage_collections" }
