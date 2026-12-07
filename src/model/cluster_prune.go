package model

import (
	"encoding/json"
	"errors"
	"time"

	"gorm.io/gorm"
)

// AppSecretRevocation records a secret version held by a node when it leaves a cluster.
type AppSecretRevocation struct {
	ID        uint      `gorm:"primaryKey" json:"-"`
	Name      string    `gorm:"size:128;not null;index:idx_secret_revocation_node" json:"name"`
	Version   int       `gorm:"not null" json:"version"`
	NodeID    string    `gorm:"size:63;not null;index:idx_secret_revocation_node" json:"node_id"`
	CreatedAt time.Time `gorm:"not null;index" json:"created_at"`
}

func (AppSecretRevocation) TableName() string { return "app_secret_revocations" }

// ClusterPruneResult identifies a node removed after its heartbeat expired.
type ClusterPruneResult struct {
	NodeID        string
	LastHeartbeat *time.Time
	Threshold     time.Duration
}

// PruneClusterNodes removes expired members and records held secret versions atomically.
func PruneClusterNodes(db *gorm.DB, primaryID string, threshold time.Duration, now time.Time) ([]ClusterPruneResult, error) {
	if db == nil || primaryID == "" {
		return nil, errors.New("cluster primary is unavailable")
	}
	if threshold == 0 {
		return nil, nil
	}
	if threshold < time.Minute {
		return nil, errors.New("cluster prune threshold must be zero or at least one minute")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	cutoff := now.Add(-threshold)
	var removed []ClusterPruneResult
	err := db.Transaction(func(tx *gorm.DB) error {
		var nodes []ClusterNode
		if err := tx.Order("id ASC").Find(&nodes).Error; err != nil {
			return err
		}
		for _, node := range nodes {
			if node.ID == primaryID {
				continue
			}
			lastHeartbeat := node.LastHeartbeat
			lastActivity := node.JoinedAt
			if lastHeartbeat != nil {
				lastActivity = lastHeartbeat.UTC()
			}
			if lastActivity.After(cutoff) {
				continue
			}
			versions := map[string]int{
				"installation_secret": node.InstallationSecretVersion,
				"cookie_signing_key":  node.CookieSigningKeyVersion,
				"csrf_token_secret":   node.CSRFTokenSecretVersion,
			}
			for name, version := range versions {
				if version == 0 {
					continue
				}
				if err := tx.Create(&AppSecretRevocation{Name: name, Version: version, NodeID: node.ID, CreatedAt: now}).Error; err != nil {
					return err
				}
			}
			result := tx.Where("id = ? AND id <> ?", node.ID, primaryID).Delete(&ClusterNode{})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				continue
			}
			lastHeartbeatValue := any(nil)
			if lastHeartbeat != nil {
				lastHeartbeatValue = lastHeartbeat.UTC()
			}
			metadata, err := json.Marshal(map[string]any{
				"node_id": node.ID, "last_heartbeat": lastHeartbeatValue, "threshold": threshold.String(),
			})
			if err != nil {
				return err
			}
			if err := tx.Create(&AuditLog{
				Action: AuditActionDelete, EntityType: AuditEntitySystem, EntityName: node.ID,
				Description: "cluster.node_pruned", Severity: AuditSeverityWarning,
				Category: AuditCategorySystem, Source: "cluster", Metadata: string(metadata),
			}).Error; err != nil {
				return err
			}
			removed = append(removed, ClusterPruneResult{NodeID: node.ID, LastHeartbeat: lastHeartbeat, Threshold: threshold})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}
