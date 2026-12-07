package model

import (
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// WebAdminSetting stores one durable server-owned web setting as JSON.
type WebAdminSetting struct {
	Key   string `gorm:"primaryKey;size:128" json:"key"`
	Value string `gorm:"type:text;not null" json:"-"`
}

// ReadWebAdminSetting returns the stored setting or the supplied default.
func ReadWebAdminSetting(db *gorm.DB, key string, fallback string) (string, error) {
	var setting WebAdminSetting
	err := db.First(&setting, "key = ?", key).Error
	if err == gorm.ErrRecordNotFound {
		return fallback, nil
	}
	if err != nil {
		return "", err
	}
	return setting.Value, nil
}

// WriteWebAdminSetting atomically replaces one server-owned web setting.
func WriteWebAdminSetting(db *gorm.DB, key string, value string) error {
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}},
		DoUpdates: clause.AssignmentColumns([]string{"value"}),
	}).Create(&WebAdminSetting{Key: key, Value: value}).Error
}
