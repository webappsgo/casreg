package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrClusterRotationNoQuorum = errors.New("cluster secret rotation aborted: no quorum")

const clusterSecretStaleAfter = 7 * 24 * time.Hour

type ClusterSecretLock struct {
	Name      string    `gorm:"primaryKey;size:255"`
	UpdatedAt time.Time `gorm:"not null"`
}

func (ClusterSecretLock) TableName() string { return "cluster_locks" }

// RotateClusterAppSecret writes one new secret version only while holding a
// database lock and after the current cluster membership reaches quorum.
func RotateClusterAppSecret(db *gorm.DB, name, value, nodeID string, grace time.Duration, now time.Time) (AppSecret, error) {
	if db == nil || strings.TrimSpace(name) == "" || strings.TrimSpace(value) == "" || strings.TrimSpace(nodeID) == "" {
		return AppSecret{}, errors.New("secret name, value, node ID, and database are required")
	}
	if strings.HasSuffix(name, "_previous") || strings.HasSuffix(name, "_previous_until") || strings.HasSuffix(name, "_previous_expires") {
		return AppSecret{}, errors.New("rotation target must be a current secret name")
	}
	if grace <= 0 {
		return AppSecret{}, errors.New("secret rotation grace period must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	dialector := db.Dialector
	if dialector.Name() == "mysql" || dialector.Name() == "sqlite" {
		if err := db.AutoMigrate(&ClusterSecretLock{}); err != nil {
			return AppSecret{}, err
		}
	}
	var rotated AppSecret
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := acquireClusterRotationLock(tx, name); err != nil {
			return err
		}
		var members, healthy int64
		if err := tx.Model(&ClusterNode{}).Count(&members).Error; err != nil {
			return err
		}
		cutoff := now.Add(-clusterDegradedAfter)
		if err := tx.Model(&ClusterNode{}).Where("status <> ? AND last_heartbeat > ?", "stale", cutoff).Count(&healthy).Error; err != nil {
			return err
		}
		if members == 0 {
			return errors.New("cluster membership is unavailable")
		}
		if healthy < members/2+1 {
			return ErrClusterRotationNoQuorum
		}
		var current AppSecret
		currentErr := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "name = ?", name).Error
		if currentErr != nil && !errors.Is(currentErr, gorm.ErrRecordNotFound) {
			return currentErr
		}
		if errors.Is(currentErr, gorm.ErrRecordNotFound) {
			return fmt.Errorf("secret %q is not initialized", name)
		}
		until := now.Add(grace).Format(time.RFC3339Nano)
		if err := putRotatedSecret(tx, name+"_previous", current.Value, now); err != nil {
			return err
		}
		if err := putRotatedSecret(tx, name+"_previous_until", until, now); err != nil {
			return err
		}
		rotated = AppSecret{Name: name, Value: value, Version: current.Version + 1, UpdatedAt: now}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "name"}},
			DoUpdates: clause.Assignments(map[string]any{"value": value, "version": rotated.Version, "updated_at": now}),
		}).Create(&rotated).Error; err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"key": name, "node_id": nodeID, "version": rotated.Version})
		if err != nil {
			return err
		}
		return tx.Create(&AuditLog{
			Action: AuditActionUpdate, EntityType: AuditEntitySystem, EntityName: name,
			Description: "config.secret_changed", Severity: AuditSeverityWarning,
			Category: AuditCategorySystem, Source: "cluster", Metadata: string(metadata),
		}).Error
	})
	if errors.Is(err, ErrClusterRotationNoQuorum) {
		metadata, marshalErr := json.Marshal(map[string]any{"key": name, "node_id": nodeID})
		if marshalErr != nil {
			return AppSecret{}, errors.Join(err, marshalErr)
		}
		auditErr := db.Create(&AuditLog{
			Action: AuditActionUpdate, EntityType: AuditEntitySystem, EntityName: name,
			Description: "cluster.rotation_aborted_no_quorum", Severity: AuditSeverityWarning,
			Category: AuditCategorySystem, Source: "cluster", Metadata: string(metadata),
		}).Error
		if auditErr != nil {
			return AppSecret{}, errors.Join(err, auditErr)
		}
	}
	return rotated, err
}

func putRotatedSecret(tx *gorm.DB, name, value string, now time.Time) error {
	var existing AppSecret
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&existing, "name = ?", name).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	version := existing.Version + 1
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "name"}},
		DoUpdates: clause.Assignments(map[string]any{"value": value, "version": version, "updated_at": now}),
	}).Create(&AppSecret{Name: name, Value: value, Version: version, UpdatedAt: now}).Error
}

func acquireClusterRotationLock(tx *gorm.DB, name string) error {
	resource := "app_secret:" + name
	dialector := tx.Dialector
	switch dialector.Name() {
	case "postgres":
		hash := fnv.New64a()
		_, _ = hash.Write([]byte(resource))
		var acquired bool
		if err := tx.Raw("SELECT pg_try_advisory_xact_lock(?)", int64(hash.Sum64())).Scan(&acquired).Error; err != nil {
			return err
		}
		if !acquired {
			return errors.New("secret rotation is already in progress")
		}
	case "mysql":
		lock := ClusterSecretLock{Name: resource, UpdatedAt: time.Now().UTC()}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&lock).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lock, "name = ?", resource).Error; err != nil {
			return err
		}
	case "sqlserver":
		var result int
		if err := tx.Raw("DECLARE @result int; EXEC @result = sp_getapplock @Resource = ?, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 0; SELECT @result", resource).Scan(&result).Error; err != nil {
			return err
		}
		if result < 0 {
			return errors.New("secret rotation is already in progress")
		}
	case "sqlite":
		lock := ClusterSecretLock{Name: resource, UpdatedAt: time.Now().UTC()}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&lock).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&lock, "name = ?", resource).Error; err != nil {
			return err
		}
	default:
		return fmt.Errorf("database driver %q does not support cluster secret rotation locks", dialector.Name())
	}
	return nil
}

// ReadAppSecretSnapshot reads all current secret rows in one query for the
// node's periodic cluster refresh. The caller must never log values.
func ReadAppSecretSnapshot(db *gorm.DB) ([]AppSecret, error) {
	if db == nil {
		return nil, errors.New("application secret database is unavailable")
	}
	var rows []AppSecret
	if err := db.Order("name ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}
