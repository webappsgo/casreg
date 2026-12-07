package model

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AppSecret stores generated application keys in the database.
type AppSecret struct {
	Name      string    `gorm:"primaryKey;type:text" json:"-"`
	Value     string    `gorm:"not null;type:text" json:"-"`
	Version   int       `gorm:"not null;default:1" json:"-"`
	UpdatedAt time.Time `json:"-"`
}

// ReadAppSecretVersion returns the current monotonic version for a named secret.
func ReadAppSecretVersion(db *gorm.DB, name string) (int, error) {
	if db == nil || strings.TrimSpace(name) == "" {
		return 0, errors.New("application secret name is required")
	}
	var row AppSecret
	if err := db.Select("version").First(&row, "name = ?", name).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return 0, nil
		}
		return 0, err
	}
	return row.Version, nil
}

// GetOrCreateAppSecret returns a stable random key, creating it atomically if absent.
func GetOrCreateAppSecret(db *gorm.DB, name string) ([]byte, error) {
	if name == "" {
		return nil, errors.New("application secret name is required")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	row := AppSecret{Name: name, Value: base64.StdEncoding.EncodeToString(secret)}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
		return nil, err
	}
	if err := db.First(&row, "name = ?", name).Error; err != nil {
		return nil, err
	}
	value, err := base64.StdEncoding.DecodeString(row.Value)
	if err != nil || len(value) != 32 {
		return nil, errors.New("stored application secret is invalid")
	}
	return value, nil
}

// ImportLegacyAppSecrets inserts migrated secrets only when no canonical row exists.
func ImportLegacyAppSecrets(db *gorm.DB, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		for name, value := range values {
			if name == "" {
				return errors.New("legacy application secret name is required")
			}
			row := AppSecret{Name: name, Value: value}
			if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// DNSCredentialsValidatedAt reads the server-written DNS provider validation time.
func DNSCredentialsValidatedAt(db *gorm.DB) (*time.Time, error) {
	var row AppSecret
	if err := db.First(&row, "name = ?", "dns_validated_at").Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	value, err := time.Parse(time.RFC3339Nano, row.Value)
	if err != nil {
		return nil, errors.New("stored DNS validation timestamp is invalid")
	}
	value = value.UTC()
	return &value, nil
}

// SetDNSCredentialsValidatedAt stores or clears the server-written validation time.
func SetDNSCredentialsValidatedAt(db *gorm.DB, validatedAt *time.Time) error {
	if validatedAt == nil {
		return db.Delete(&AppSecret{}, "name = ?", "dns_validated_at").Error
	}
	row := AppSecret{Name: "dns_validated_at", Value: validatedAt.UTC().Format(time.RFC3339Nano)}
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "name"}}, DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"})}).Create(&row).Error
}
