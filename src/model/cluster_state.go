package model

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const clusterAPIKeyHashName = "cluster.api_key_hash"

// ClusterState stores shared values and node-owned state in the remote database.
type ClusterState struct {
	Key       string    `gorm:"primaryKey;size:255"`
	NodeID    string    `gorm:"primaryKey;size:255;not null;default:''"`
	Value     string    `gorm:"type:text;not null"`
	UpdatedAt time.Time `gorm:"not null"`
}

func (ClusterState) TableName() string { return "srv_cluster_state" }

// ClusterIdentity is the stable, shared name and ID included in join payloads.
type ClusterIdentity struct {
	ID   string
	Name string
}

// MigrateClusterState creates the cluster state table without removing data.
func MigrateClusterState(db *gorm.DB) error {
	if db == nil {
		return errors.New("cluster database is unavailable")
	}
	return db.AutoMigrate(&ClusterState{})
}

// SetClusterAPIKeyHash stores only the SHA-256 digest of the global cluster key.
func SetClusterAPIKeyHash(db *gorm.DB, digest string) error {
	if db == nil || len(digest) != 64 {
		return errors.New("cluster API key digest is invalid")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return errors.New("cluster API key digest is invalid")
	}
	if err := MigrateClusterState(db); err != nil {
		return err
	}
	now := time.Now().UTC()
	row := ClusterState{Key: clusterAPIKeyHashName, Value: digest, UpdatedAt: now}
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}, {Name: "node_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
	}).Create(&row).Error
}

// GetClusterAPIKeyHash returns the stored digest without exposing a plaintext key.
func GetClusterAPIKeyHash(db *gorm.DB) (string, error) {
	if db == nil {
		return "", errors.New("cluster database is unavailable")
	}
	var row ClusterState
	err := db.Where("key = ? AND node_id = ?", clusterAPIKeyHashName, "").First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if row.Value == "" {
		return "", nil
	}
	if len(row.Value) != 64 {
		return "", errors.New("stored cluster API key digest is invalid")
	}
	if _, err := hex.DecodeString(row.Value); err != nil {
		return "", errors.New("stored cluster API key digest is invalid")
	}
	return row.Value, nil
}

// HasClusterAPIKeyState reports whether the primary has processed its initial
// cluster-key setting, including an operator's later removal of that key.
func HasClusterAPIKeyState(db *gorm.DB) (bool, error) {
	if db == nil {
		return false, errors.New("cluster database is unavailable")
	}
	var count int64
	err := db.Model(&ClusterState{}).Where("key = ? AND node_id = ?", clusterAPIKeyHashName, "").Count(&count).Error
	return count > 0, err
}

// RemoveClusterAPIKeyHash removes the global key digest without affecting joined nodes.
func RemoveClusterAPIKeyHash(db *gorm.DB) error {
	if db == nil {
		return errors.New("cluster database is unavailable")
	}
	return db.Model(&ClusterState{}).Where("key = ? AND node_id = ?", clusterAPIKeyHashName, "").Updates(map[string]any{
		"value": "", "updated_at": time.Now().UTC(),
	}).Error
}

// ReadClusterStateString reads a JSON-encoded string without creating cluster state.
func ReadClusterStateString(db *gorm.DB, key string) (string, bool, error) {
	if db == nil || strings.TrimSpace(key) == "" {
		return "", false, errors.New("cluster state is unavailable")
	}
	var row ClusterState
	err := db.Where("key = ? AND node_id = ?", key, "").First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var value string
	if err := json.Unmarshal([]byte(row.Value), &value); err != nil {
		return "", false, errors.New("stored cluster state is invalid")
	}
	return value, true, nil
}

// GetOrCreateClusterIdentity atomically initializes global cluster identity once.
func GetOrCreateClusterIdentity(db *gorm.DB, fallbackName string) (ClusterIdentity, error) {
	if db == nil {
		return ClusterIdentity{}, errors.New("cluster database is unavailable")
	}
	name := strings.TrimSpace(fallbackName)
	if name == "" {
		name = "Production"
	}
	var identity ClusterIdentity
	err := db.Transaction(func(tx *gorm.DB) error {
		var idRow, nameRow ClusterState
		idErr := tx.Where("key = ? AND node_id = ?", "cluster.id", "").First(&idRow).Error
		nameErr := tx.Where("key = ? AND node_id = ?", "cluster.name", "").First(&nameRow).Error
		if idErr != nil && !errors.Is(idErr, gorm.ErrRecordNotFound) {
			return idErr
		}
		if nameErr != nil && !errors.Is(nameErr, gorm.ErrRecordNotFound) {
			return nameErr
		}
		if errors.Is(idErr, gorm.ErrRecordNotFound) {
			generatedID, err := newClusterID()
			if err != nil {
				return err
			}
			idRow = ClusterState{Key: "cluster.id", NodeID: "", Value: mustJSON(generatedID), UpdatedAt: time.Now().UTC()}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&idRow).Error; err != nil {
				return err
			}
			if err := tx.Where("key = ? AND node_id = ?", "cluster.id", "").First(&idRow).Error; err != nil {
				return err
			}
		}
		if errors.Is(nameErr, gorm.ErrRecordNotFound) {
			nameRow = ClusterState{Key: "cluster.name", NodeID: "", Value: mustJSON(name), UpdatedAt: time.Now().UTC()}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&nameRow).Error; err != nil {
				return err
			}
			if err := tx.Where("key = ? AND node_id = ?", "cluster.name", "").First(&nameRow).Error; err != nil {
				return err
			}
		}
		if err := json.Unmarshal([]byte(idRow.Value), &identity.ID); err != nil || !validClusterID(identity.ID) {
			return errors.New("stored cluster ID is invalid")
		}
		if err := json.Unmarshal([]byte(nameRow.Value), &identity.Name); err != nil || strings.TrimSpace(identity.Name) == "" {
			return errors.New("stored cluster name is invalid")
		}
		return nil
	})
	if err != nil {
		return ClusterIdentity{}, err
	}
	return identity, nil
}

// InitializeClusterPrimary creates the cluster's first identity and registers its primary.
func InitializeClusterPrimary(db *gorm.DB, fallbackName string, node ClusterNode, apiKeyDigest string) (ClusterIdentity, error) {
	if db == nil || !ValidClusterNodeID(node.ID) || strings.TrimSpace(node.DisplayName) == "" || strings.TrimSpace(node.Hostname) == "" || strings.TrimSpace(node.PublicURL) == "" {
		return ClusterIdentity{}, errors.New("primary node identity is invalid")
	}
	if err := MigrateClusterNodes(db); err != nil {
		return ClusterIdentity{}, err
	}
	var identity ClusterIdentity
	err := db.Transaction(func(tx *gorm.DB) error {
		var existing ClusterState
		err := tx.Where("key = ? AND node_id = ?", "cluster.id", "").First(&existing).Error
		if err == nil {
			return errors.New("cluster is already initialized")
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		created, err := GetOrCreateClusterIdentity(tx, fallbackName)
		if err != nil {
			return err
		}
		if err := setClusterStateString(tx, "cluster.primary_node_id", node.ID); err != nil {
			return err
		}
		if apiKeyDigest != "" {
			var keyState ClusterState
			keyErr := tx.Where("key = ? AND node_id = ?", clusterAPIKeyHashName, "").First(&keyState).Error
			if errors.Is(keyErr, gorm.ErrRecordNotFound) {
				if len(apiKeyDigest) != 64 {
					return errors.New("cluster API key digest is invalid")
				}
				if _, err := hex.DecodeString(apiKeyDigest); err != nil {
					return errors.New("cluster API key digest is invalid")
				}
				if err := tx.Create(&ClusterState{Key: clusterAPIKeyHashName, NodeID: "", Value: apiKeyDigest, UpdatedAt: time.Now().UTC()}).Error; err != nil {
					return err
				}
			} else if keyErr != nil {
				return keyErr
			}
		}
		now := time.Now().UTC()
		node.JoinedAt = now
		if node.Status == "" {
			node.Status = "healthy"
		}
		if err := tx.Create(&node).Error; err != nil {
			return err
		}
		identity = created
		return nil
	})
	if err != nil {
		return ClusterIdentity{}, err
	}
	return identity, nil
}

func setClusterStateString(db *gorm.DB, key, value string) error {
	row := ClusterState{Key: key, NodeID: "", Value: mustJSON(value), UpdatedAt: time.Now().UTC()}
	return db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "key"}, {Name: "node_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
	}).Create(&row).Error
}

func newClusterID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", errors.New("could not create cluster identity")
	}
	return "cluster_" + hex.EncodeToString(bytes), nil
}

func validClusterID(value string) bool {
	if !strings.HasPrefix(value, "cluster_") || len(value) != len("cluster_")+32 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "cluster_"))
	return err == nil
}

func mustJSON(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
