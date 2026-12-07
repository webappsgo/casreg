package model

import (
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	PullResourceOCIRepository = "oci_repo"
	PullResourceOCITag        = "oci_tag"
	PullResourceIncusImage    = "incus_image"
)

// PullStat stores one UTC daily pull aggregate for an image or tag.
type PullStat struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	ResourceType string    `gorm:"size:32;not null;uniqueIndex:idx_pull_stats_resource_day" json:"resource_type"`
	ResourceID   uint      `gorm:"not null;uniqueIndex:idx_pull_stats_resource_day" json:"resource_id"`
	Date         time.Time `gorm:"type:date;not null;uniqueIndex:idx_pull_stats_resource_day" json:"date"`
	PullCount    int64     `gorm:"not null;default:0" json:"pull_count"`
}

// RecordPull increments the daily aggregate for a resource.
func RecordPull(db *gorm.DB, resourceType string, resourceID uint, at time.Time) error {
	if db == nil || resourceType == "" || resourceID == 0 {
		return gorm.ErrInvalidData
	}
	day := time.Date(at.UTC().Year(), at.UTC().Month(), at.UTC().Day(), 0, 0, 0, 0, time.UTC)
	stat := PullStat{ResourceType: resourceType, ResourceID: resourceID, Date: day, PullCount: 1}
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "resource_type"}, {Name: "resource_id"}, {Name: "date"}},
		DoUpdates: clause.Assignments(map[string]any{"pull_count": gorm.Expr("pull_count + 1")}),
	}).Create(&stat).Error
}

// RecordOCIPull increments repository and, when present, tag totals and daily buckets.
func RecordOCIPull(db *gorm.DB, repositoryID, tagID uint, at time.Time) error {
	if db == nil || repositoryID == 0 {
		return gorm.ErrInvalidData
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&Repository{}).Where("id = ?", repositoryID).UpdateColumn("pull_count", gorm.Expr("pull_count + 1")).Error; err != nil {
			return err
		}
		if err := RecordPull(tx, PullResourceOCIRepository, repositoryID, at); err != nil {
			return err
		}
		if tagID == 0 {
			return nil
		}
		if err := tx.Model(&Tag{}).Where("id = ?", tagID).Updates(map[string]any{
			"pull_count":  gorm.Expr("pull_count + 1"),
			"last_pulled": at.UTC(),
		}).Error; err != nil {
			return err
		}
		return RecordPull(tx, PullResourceOCITag, tagID, at)
	})
}

// RecordIncusPull increments an image's lifetime and daily pull counts.
func RecordIncusPull(db *gorm.DB, imageID uint, at time.Time) error {
	if db == nil || imageID == 0 {
		return gorm.ErrInvalidData
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&IncusImage{}).Where("id = ?", imageID).UpdateColumn("pull_count", gorm.Expr("pull_count + 1")).Error; err != nil {
			return err
		}
		return RecordPull(tx, PullResourceIncusImage, imageID, at)
	})
}
