package model

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

var ErrSAMLAssertionReplay = errors.New("SAML assertion was already consumed")

// SAMLAssertionReplay records an assertion ID only for its validity window.
type SAMLAssertionReplay struct {
	IDHash    string    `gorm:"primaryKey;size:64" json:"-"`
	ExpiresAt time.Time `gorm:"not null;index" json:"-"`
	CreatedAt time.Time `json:"-"`
}

func (SAMLAssertionReplay) TableName() string { return "saml_assertion_replays" }

// ConsumeSAMLAssertionID atomically rejects replayed assertion identifiers.
func ConsumeSAMLAssertionID(db *gorm.DB, assertionID string, expiresAt time.Time) error {
	if assertionID == "" || !expiresAt.After(time.Now().UTC()) {
		return ErrSAMLAssertionReplay
	}
	row := SAMLAssertionReplay{IDHash: HashToken(assertionID), ExpiresAt: expiresAt.UTC(), CreatedAt: time.Now().UTC()}
	if err := db.Create(&row).Error; err != nil {
		return ErrSAMLAssertionReplay
	}
	return nil
}

func PruneExpiredSAMLAssertionIDs(db *gorm.DB, now time.Time) error {
	return db.Where("expires_at <= ?", now.UTC()).Delete(&SAMLAssertionReplay{}).Error
}
