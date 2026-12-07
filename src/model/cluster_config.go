package model

import (
	"encoding/json"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrClusterConfigConflict = errors.New("cluster configuration changed concurrently")

// ClusterConfig stores one JSON leaf of the shared area-file configuration.
type ClusterConfig struct {
	Key       string    `gorm:"primaryKey;size:255"`
	Value     string    `gorm:"type:text;not null"`
	Revision  int64     `gorm:"not null;default:1"`
	UpdatedBy string    `gorm:"size:255;not null;default:admin"`
	UpdatedAt time.Time `gorm:"not null"`
}

func (ClusterConfig) TableName() string { return "srv_config" }

// ClusterConfigMeta stores the shared change counter, not a row revision.
type ClusterConfigMeta struct {
	ID        int       `gorm:"primaryKey;check:id = 1"`
	Version   int64     `gorm:"not null;default:0"`
	UpdatedAt time.Time `gorm:"not null"`
}

func (ClusterConfigMeta) TableName() string { return "srv_config_meta" }

// MigrateClusterConfig creates the remote shared-config tables additively.
func MigrateClusterConfig(db *gorm.DB) error {
	if db == nil {
		return errors.New("cluster database is unavailable")
	}
	if err := db.AutoMigrate(&ClusterConfig{}, &ClusterConfigMeta{}); err != nil {
		return err
	}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&ClusterConfigMeta{ID: 1, UpdatedAt: time.Now().UTC()}).Error; err != nil {
		return err
	}
	return nil
}

// ReadClusterConfig returns a stable key-ordered configuration snapshot.
func ReadClusterConfig(db *gorm.DB) ([]ClusterConfig, int64, error) {
	if db == nil {
		return nil, 0, errors.New("cluster database is unavailable")
	}
	var rows []ClusterConfig
	if err := db.Order("key ASC").Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	var meta ClusterConfigMeta
	if err := db.First(&meta, "id = ?", 1).Error; err != nil {
		return nil, 0, err
	}
	return rows, meta.Version, nil
}

// WriteClusterConfig uses the observed row revision as its compare-and-swap precondition.
func WriteClusterConfig(db *gorm.DB, key string, encodedValue []byte, expectedRevision *int64, updatedBy string, now time.Time) (int64, error) {
	if db == nil || key == "" || len(key) > 255 || !json.Valid(encodedValue) || updatedBy == "" {
		return 0, errors.New("cluster configuration update is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	var revision int64
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&ClusterConfigMeta{ID: 1, UpdatedAt: now}).Error; err != nil {
			return err
		}
		if expectedRevision == nil {
			row := ClusterConfig{Key: key, Value: string(encodedValue), Revision: 1, UpdatedBy: updatedBy, UpdatedAt: now}
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return ErrClusterConfigConflict
			}
			revision = row.Revision
		} else {
			result := tx.Model(&ClusterConfig{}).
				Where("key = ? AND revision = ?", key, *expectedRevision).
				Updates(map[string]any{"value": string(encodedValue), "revision": gorm.Expr("revision + 1"), "updated_by": updatedBy, "updated_at": now})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return ErrClusterConfigConflict
			}
			revision = *expectedRevision + 1
		}
		return tx.Model(&ClusterConfigMeta{}).Where("id = ?", 1).Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}).Error
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}
