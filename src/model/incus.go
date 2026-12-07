package model

import "time"

// IncusImage stores an Incus image's content-addressed metadata and rootfs.
type IncusImage struct {
	Base
	RegistryID     uint   `gorm:"not null;index:idx_incus_registry_fingerprint,unique" json:"registry_id"`
	Fingerprint    string `gorm:"not null;index:idx_incus_registry_fingerprint,unique;size:64" json:"fingerprint"`
	MetadataDigest string `gorm:"not null;size:71" json:"-"`
	RootFSDigest   string `gorm:"not null;size:71" json:"-"`
	OS             string `gorm:"size:128" json:"os"`
	Release        string `gorm:"size:128" json:"release"`
	Variant        string `gorm:"size:128" json:"variant"`
	Architecture   string `gorm:"size:128" json:"architecture"`
	ImageType      string `gorm:"not null;default:container;size:16" json:"type"`
	MetadataSize   int64  `gorm:"not null;default:0" json:"metadata_size"`
	RootFSSize     int64  `gorm:"not null;default:0" json:"rootfs_size"`
	IsPublic       bool   `gorm:"not null;default:false;index" json:"public"`
	PushedBy       uint   `gorm:"not null;index" json:"pushed_by"`
	PullCount      int64  `gorm:"not null;default:0" json:"pull_count"`
	RollingPulls   int64  `gorm:"->;-:migration" json:"-"`
}

// IncusAlias names an image within the registry catalog.
type IncusAlias struct {
	Base
	RegistryID   uint   `gorm:"not null;uniqueIndex:idx_incus_alias_registry_name" json:"-"`
	IncusImageID uint   `gorm:"not null;index" json:"incus_image_id"`
	Name         string `gorm:"not null;uniqueIndex:idx_incus_alias_registry_name;size:255" json:"name"`
	Description  string `gorm:"size:1024" json:"description"`
}

// IncusOperation records the completion state of an Incus protocol action.
type IncusOperation struct {
	Base
	UUID      string    `gorm:"not null;uniqueIndex;size:36" json:"id"`
	UserID    uint      `gorm:"not null;index" json:"user_id"`
	Operation string    `gorm:"not null;size:32" json:"operation"`
	Status    string    `gorm:"not null;size:16;index" json:"status"`
	Error     string    `gorm:"type:text" json:"error,omitempty"`
	ImageID   uint      `gorm:"not null;default:0" json:"image_id,omitempty"`
	ExpiresAt time.Time `gorm:"not null;index" json:"expires_at"`
}
