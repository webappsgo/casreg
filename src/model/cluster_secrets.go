package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const clusterEncryptionKeyPath = "server.security.encryption_key"

// ClusterSecret stores one encrypted secrets.yml value shared by cluster nodes.
type ClusterSecret struct {
	Key       string    `gorm:"primaryKey;size:512" json:"-"`
	ValueEnc  string    `gorm:"column:value_enc;not null;type:text" json:"-"`
	Version   int64     `gorm:"not null" json:"-"`
	UpdatedAt time.Time `gorm:"not null" json:"-"`
	UpdatedBy string    `gorm:"size:63;not null" json:"-"`
}

func (ClusterSecret) TableName() string { return "srv_secrets" }

// ClusterSecretsMeta tracks changes across keys so polling sees every write.
type ClusterSecretsMeta struct {
	ID        uint      `gorm:"primaryKey"`
	Version   int64     `gorm:"not null"`
	UpdatedAt time.Time `gorm:"not null"`
}

func (ClusterSecretsMeta) TableName() string { return "srv_secrets_meta" }

// MigrateClusterSecrets creates the encrypted secret table and its poll version.
func MigrateClusterSecrets(db *gorm.DB) error {
	if db == nil {
		return errors.New("cluster secret database is unavailable")
	}
	if err := db.AutoMigrate(&ClusterSecret{}, &ClusterSecretsMeta{}); err != nil {
		return err
	}
	meta := ClusterSecretsMeta{ID: 1, UpdatedAt: time.Now().UTC()}
	return db.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecretsMeta{}).Clauses(clause.OnConflict{DoNothing: true}).Create(&meta).Error
}

// ClusterSecretsVersion returns the global version used by five-second polls.
func ClusterSecretsVersion(db *gorm.DB) (int64, error) {
	if db == nil {
		return 0, errors.New("cluster secret database is unavailable")
	}
	var meta ClusterSecretsMeta
	if err := db.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecretsMeta{}).First(&meta, "id = ?", 1).Error; err != nil {
		return 0, err
	}
	return meta.Version, nil
}

// ReadClusterSecrets decrypts all shared values without returning encryption
// material in the model representation.
func ReadClusterSecrets(db *gorm.DB) (map[string]string, int64, error) {
	key, err := clusterSecretEncryptionKey(db)
	if err != nil {
		return nil, 0, err
	}
	var rows []ClusterSecret
	if err := db.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecret{}).Order(clause.OrderByColumn{Column: clause.Column{Name: "key"}}).Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	values := make(map[string]string, len(rows))
	for _, row := range rows {
		value, err := decryptClusterSecret(key, row.Key, row.ValueEnc)
		if err != nil {
			return nil, 0, fmt.Errorf("decrypt cluster secret %q: %w", row.Key, err)
		}
		values[row.Key] = value
	}
	version, err := ClusterSecretsVersion(db)
	if err != nil {
		return nil, 0, err
	}
	return values, version, nil
}

// WriteClusterSecret encrypts and versions a shared secret. An empty value is
// an encrypted deletion marker for the secrets.yml writer.
func WriteClusterSecret(db *gorm.DB, keyName, value, nodeID string, now time.Time) (ClusterSecret, error) {
	keyName = strings.TrimSpace(keyName)
	nodeID = strings.TrimSpace(nodeID)
	if db == nil || keyName == "" || nodeID == "" || len(nodeID) > 63 {
		return ClusterSecret{}, errors.New("cluster secret key, node ID, and database are required")
	}
	if keyName == clusterEncryptionKeyPath {
		return ClusterSecret{}, errors.New("the server encryption key is distributed only by the cluster join and rotation flows")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	key, err := clusterSecretEncryptionKey(db)
	if err != nil {
		return ClusterSecret{}, err
	}
	encoded, err := encryptClusterSecret(key, keyName, value)
	if err != nil {
		return ClusterSecret{}, err
	}
	if err := MigrateClusterSecrets(db); err != nil {
		return ClusterSecret{}, err
	}
	var written ClusterSecret
	err = db.Transaction(func(tx *gorm.DB) error {
		var meta ClusterSecretsMeta
		if err := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecretsMeta{}).Clauses(clause.Locking{Strength: "UPDATE"}).First(&meta, "id = ?", 1).Error; err != nil {
			return err
		}
		var current ClusterSecret
		lookupErr := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecret{}).Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, "key = ?", keyName).Error
		if lookupErr != nil && !errors.Is(lookupErr, gorm.ErrRecordNotFound) {
			return lookupErr
		}
		version := current.Version + 1
		written = ClusterSecret{Key: keyName, ValueEnc: encoded, Version: version, UpdatedAt: now, UpdatedBy: nodeID}
		if err := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecret{}).Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "key"}},
			DoUpdates: clause.Assignments(map[string]any{
				"value_enc": encoded, "version": version, "updated_at": now, "updated_by": nodeID,
			}),
		}).Create(&written).Error; err != nil {
			return err
		}
		if err := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecretsMeta{}).Where("id = ?", 1).Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}).Error; err != nil {
			return err
		}
		metadata, err := json.Marshal(map[string]any{"key": keyName, "node_id": nodeID, "version": version})
		if err != nil {
			return err
		}
		return tx.Session(&gorm.Session{NewDB: true}).Model(&AuditLog{}).Create(&AuditLog{
			Action: AuditActionUpdate, EntityType: AuditEntitySystem, EntityName: keyName,
			Description: "config.secret_changed", Severity: AuditSeverityWarning,
			Category: AuditCategorySystem, Source: "cluster", Metadata: string(metadata),
		}).Error
	})
	return written, err
}

// SeedClusterSecrets adds initial secrets to an empty cluster table without
// replacing an existing shared value.
func SeedClusterSecrets(db *gorm.DB, values map[string]string, nodeID string, now time.Time) error {
	if db == nil || strings.TrimSpace(nodeID) == "" || len(nodeID) > 63 {
		return errors.New("cluster secret database and node ID are required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	key, err := clusterSecretEncryptionKey(db)
	if err != nil {
		return err
	}
	if err := MigrateClusterSecrets(db); err != nil {
		return err
	}
	keys := make([]string, 0, len(values))
	for name := range values {
		if strings.TrimSpace(name) != "" && name != clusterEncryptionKeyPath {
			keys = append(keys, name)
		}
	}
	sort.Strings(keys)
	return db.Transaction(func(tx *gorm.DB) error {
		var meta ClusterSecretsMeta
		if err := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecretsMeta{}).Clauses(clause.Locking{Strength: "UPDATE"}).First(&meta, "id = ?", 1).Error; err != nil {
			return err
		}
		var existing int64
		if err := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecret{}).Count(&existing).Error; err != nil {
			return err
		}
		if existing != 0 {
			return nil
		}
		for _, name := range keys {
			encoded, err := encryptClusterSecret(key, name, values[name])
			if err != nil {
				return err
			}
			row := ClusterSecret{Key: name, ValueEnc: encoded, Version: 1, UpdatedAt: now, UpdatedBy: nodeID}
			result := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecret{}).Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected == 0 {
				continue
			}
			if err := tx.Session(&gorm.Session{NewDB: true}).Model(&ClusterSecretsMeta{}).Where("id = ?", 1).Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}).Error; err != nil {
				return err
			}
			metadata, err := json.Marshal(map[string]any{"key": name, "node_id": nodeID, "version": 1})
			if err != nil {
				return err
			}
			if err := tx.Session(&gorm.Session{NewDB: true}).Model(&AuditLog{}).Create(&AuditLog{
				Action: AuditActionCreate, EntityType: AuditEntitySystem, EntityName: name,
				Description: "config.secret_changed", Severity: AuditSeverityWarning,
				Category: AuditCategorySystem, Source: "cluster", Metadata: string(metadata),
			}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func clusterSecretEncryptionKey(db *gorm.DB) ([]byte, error) {
	if db == nil {
		return nil, errors.New("cluster secret database is unavailable")
	}
	return configuredEncryptionKey(db)
}

func encryptClusterSecret(key []byte, name, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errors.New("server encryption key is invalid")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), []byte(name))
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptClusterSecret(key []byte, name, encoded string) (string, error) {
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return "", errors.New("stored cluster secret has an unsupported encoding")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", errors.New("stored cluster secret encoding is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errors.New("server encryption key is invalid")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("stored cluster secret is truncated")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(name))
	if err != nil {
		return "", errors.New("stored cluster secret authentication failed")
	}
	return string(plaintext), nil
}
