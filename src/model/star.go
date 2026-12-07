package model

// Star records one user's interest in a public registry image.
type Star struct {
	Base
	UserID       uint   `gorm:"not null;uniqueIndex:idx_star_owner_image,priority:1;index" json:"user_id"`
	ResourceType string `gorm:"not null;uniqueIndex:idx_star_owner_image,priority:2;size:32" json:"resource_type"`
	ResourceID   uint   `gorm:"not null;uniqueIndex:idx_star_owner_image,priority:3" json:"resource_id"`
}

func (Star) TableName() string { return "stars" }
