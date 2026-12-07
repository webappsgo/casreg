package model

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

// CleanupSecurityHistory removes closed reports and old non-permanent IP-block history.
func CleanupSecurityHistory(db *gorm.DB, now time.Time, reportRetentionDays, ipBlockRetentionDays int) error {
	if db == nil || reportRetentionDays < 1 || ipBlockRetentionDays < 1 {
		return errors.New("security cleanup database and retention periods are required")
	}
	now = now.UTC()
	reportCutoff := now.AddDate(0, 0, -reportRetentionDays)
	blockCutoff := now.AddDate(0, 0, -ipBlockRetentionDays)
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("closed_at IS NOT NULL AND closed_at <= ?", reportCutoff).Delete(&SecurityReport{}).Error; err != nil {
			return err
		}
		return tx.Where("type <> ? AND COALESCE(released_at, expires_at) IS NOT NULL AND COALESCE(released_at, expires_at) <= ?", IPBlockPermanent, blockCutoff).Delete(&IPBlock{}).Error
	})
}
