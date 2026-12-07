package model

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const clusterDegradedAfter = 90 * time.Second
const clusterOfflineAfter = 5 * time.Minute

var ErrClusterNodeRemoved = errors.New("cluster node has been removed")

// ClusterHeartbeat contains the version and system data a node publishes.
type ClusterHeartbeat struct {
	Version                    string
	CommitHash                 string
	InstallationSecretVersion  int
	ServerEncryptionKeyVersion int
	CookieSigningKeyVersion    int
	CSRFTokenSecretVersion     int
	LearnedOriginsVersion      *time.Time
	SystemInfo                 string
}

// RecordClusterHeartbeat updates one node and performs the shared primary election.
func RecordClusterHeartbeat(db *gorm.DB, nodeID string, heartbeat ClusterHeartbeat, now time.Time) (string, error) {
	if db == nil || !ValidClusterNodeID(nodeID) {
		return "", errors.New("cluster heartbeat identity is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if !json.Valid([]byte(heartbeat.SystemInfo)) {
		heartbeat.SystemInfo = `{}`
	}
	var primaryID string
	err := db.Transaction(func(tx *gorm.DB) error {
		var existing ClusterNode
		if err := tx.First(&existing, "id = ?", nodeID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrClusterNodeRemoved
			}
			return err
		}
		secretVersions := map[string]int{
			"installation_secret": heartbeat.InstallationSecretVersion,
			"cookie_signing_key":  heartbeat.CookieSigningKeyVersion,
			"csrf_token_secret":   heartbeat.CSRFTokenSecretVersion,
		}
		var drift []map[string]any
		stale := false
		for name, reportedVersion := range secretVersions {
			var current AppSecret
			if err := tx.Select("name", "version", "updated_at").First(&current, "name = ?", name).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					continue
				}
				return err
			}
			if reportedVersion >= current.Version {
				continue
			}
			drift = append(drift, map[string]any{"name": name, "node_version": reportedVersion, "current_version": current.Version})
			if now.Sub(current.UpdatedAt.UTC()) > clusterSecretStaleAfter {
				stale = true
			}
		}
		updates := map[string]any{
			"version": heartbeat.Version, "commit_hash": heartbeat.CommitHash,
			"installation_secret_version":            heartbeat.InstallationSecretVersion,
			"server_security_encryption_key_version": heartbeat.ServerEncryptionKeyVersion,
			"cookie_signing_key_version":             heartbeat.CookieSigningKeyVersion,
			"csrf_token_secret_version":              heartbeat.CSRFTokenSecretVersion,
			"learned_origins_version":                heartbeat.LearnedOriginsVersion,
			"last_heartbeat":                         now, "status": "healthy", "system_info": heartbeat.SystemInfo,
		}
		if stale {
			updates["status"] = "stale"
		}
		result := tx.Model(&ClusterNode{}).Where("id = ?", nodeID).Updates(updates)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrClusterNodeRemoved
		}
		var nodes []ClusterNode
		if err := tx.Order("id ASC").Find(&nodes).Error; err != nil {
			return err
		}
		for _, node := range nodes {
			if node.Status == "removed" || (node.Status == "stale" && node.ID != nodeID) {
				continue
			}
			if node.ID == nodeID && stale {
				continue
			}
			status := "healthy"
			if node.LastHeartbeat == nil {
				status = "offline"
			} else {
				age := now.Sub(node.LastHeartbeat.UTC())
				if age >= clusterOfflineAfter {
					status = "offline"
				} else if age >= clusterDegradedAfter {
					status = "degraded"
				}
			}
			if status != node.Status {
				if err := tx.Model(&ClusterNode{}).Where("id = ?", node.ID).Update("status", status).Error; err != nil {
					return err
				}
			}
		}
		if len(drift) > 0 && (existing.InstallationSecretVersion != heartbeat.InstallationSecretVersion || existing.CookieSigningKeyVersion != heartbeat.CookieSigningKeyVersion || existing.CSRFTokenSecretVersion != heartbeat.CSRFTokenSecretVersion || (existing.Status != "stale" && stale)) {
			metadata, err := json.Marshal(map[string]any{"node_id": nodeID, "versions": drift})
			if err != nil {
				return err
			}
			if err := tx.Create(&AuditLog{
				Action: AuditActionUpdate, EntityType: AuditEntitySystem, EntityName: nodeID,
				Description: "cluster.secret_version_drift", Severity: AuditSeverityWarning,
				Category: AuditCategorySystem, Source: "cluster", Metadata: string(metadata),
			}).Error; err != nil {
				return err
			}
		}
		state := ClusterState{Key: "cluster.primary_node_id", NodeID: "", Value: `""`, UpdatedAt: now}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&state).Error; err != nil {
			return err
		}
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("key = ? AND node_id = ?", state.Key, "").First(&state).Error; err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(state.Value), &primaryID); err != nil {
			return errors.New("stored primary node ID is invalid")
		}
		for _, node := range nodes {
			if node.ID == primaryID && node.LastHeartbeat != nil && now.Sub(node.LastHeartbeat.UTC()) < clusterOfflineAfter {
				return nil
			}
		}
		primaryID = ""
		healthyCutoff := now.Add(-clusterDegradedAfter)
		for _, node := range nodes {
			if node.Status != "stale" && node.LastHeartbeat != nil && node.LastHeartbeat.UTC().After(healthyCutoff) {
				primaryID = node.ID
				break
			}
		}
		if primaryID == "" {
			return nil
		}
		encoded, err := json.Marshal(primaryID)
		if err != nil {
			return err
		}
		return tx.Model(&ClusterState{}).Where("key = ? AND node_id = ?", state.Key, "").Updates(map[string]any{"value": string(encoded), "updated_at": now}).Error
	})
	if err != nil {
		return "", err
	}
	return primaryID, nil
}

// ClusterPrimaryNodeID returns the recorded primary without electing a replacement.
func ClusterPrimaryNodeID(db *gorm.DB) (string, error) {
	if db == nil {
		return "", errors.New("cluster database is unavailable")
	}
	primaryID, exists, err := ReadClusterStateString(db, "cluster.primary_node_id")
	if err != nil || !exists {
		return "", err
	}
	return strings.TrimSpace(primaryID), nil
}

// ReadLearnedOriginsVersion returns the newest learned-origin observation time.
func ReadLearnedOriginsVersion(db *gorm.DB) (*time.Time, error) {
	if db == nil {
		return nil, errors.New("cluster database is unavailable")
	}
	if !db.Migrator().HasTable("learned_origins") {
		return nil, nil
	}
	var result struct {
		Latest *int64 `gorm:"column:latest"`
	}
	if err := db.Table("learned_origins").Select("MAX(observed_at) AS latest").Scan(&result).Error; err != nil {
		return nil, err
	}
	if result.Latest == nil {
		return nil, nil
	}
	value := time.Unix(*result.Latest, 0).UTC()
	return &value, nil
}
