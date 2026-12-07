package model

import (
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrExternalIdentityConflict = errors.New("external identity is already linked")

// ExternalIdentity links one stable provider subject to exactly one local account.
type ExternalIdentity struct {
	Base
	ProviderType     string    `gorm:"not null;uniqueIndex:idx_external_identity_subject,priority:1;size:16" json:"-"`
	ProviderName     string    `gorm:"not null;uniqueIndex:idx_external_identity_subject,priority:2;size:128" json:"-"`
	ExternalID       string    `gorm:"not null;uniqueIndex:idx_external_identity_subject,priority:3;size:512" json:"-"`
	AccountType      string    `gorm:"not null;uniqueIndex:idx_external_identity_subject,priority:4;index:idx_external_identity_account,priority:1;size:16" json:"-"`
	AccountID        uint      `gorm:"not null;index:idx_external_identity_account,priority:2" json:"-"`
	GroupsJSON       string    `gorm:"type:text;not null;default:'[]'" json:"-"`
	SAMLNameID       string    `gorm:"size:512" json:"-"`
	SAMLSessionIndex string    `gorm:"size:512" json:"-"`
	LastSync         time.Time `gorm:"not null;index" json:"-"`
}

// LinkExternalIdentity creates or refreshes a provider link without permitting
// a subject to move between accounts during a concurrent login.
func LinkExternalIdentity(db *gorm.DB, identity ExternalIdentity) error {
	if identity.ProviderType != "oidc" && identity.ProviderType != "ldap" && identity.ProviderType != "saml" || identity.ProviderName == "" || identity.ExternalID == "" || (identity.AccountType != "user" && identity.AccountType != "server_admin") || identity.AccountID == 0 {
		return ErrExternalIdentityConflict
	}
	now := time.Now().UTC()
	identity.LastSync = now
	return db.Transaction(func(tx *gorm.DB) error {
		var current ExternalIdentity
		err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("provider_type = ? AND provider_name = ? AND external_id = ? AND account_type = ?", identity.ProviderType, identity.ProviderName, identity.ExternalID, identity.AccountType).First(&current).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return tx.Create(&identity).Error
		}
		if err != nil {
			return err
		}
		if current.AccountType != identity.AccountType || current.AccountID != identity.AccountID {
			return ErrExternalIdentityConflict
		}
		return tx.Model(&current).Updates(map[string]any{"groups_json": identity.GroupsJSON, "saml_name_id": identity.SAMLNameID, "saml_session_index": identity.SAMLSessionIndex, "last_sync": now}).Error
	})
}

// FindExternalIdentity resolves a stable provider identity without using mutable names.
func FindExternalIdentity(db *gorm.DB, providerType, providerName, externalID string) (ExternalIdentity, error) {
	var identity ExternalIdentity
	if providerType != "oidc" && providerType != "ldap" && providerType != "saml" || providerName == "" || externalID == "" {
		return identity, ErrExternalIdentityConflict
	}
	err := db.Where("provider_type = ? AND provider_name = ? AND external_id = ?", providerType, providerName, externalID).First(&identity).Error
	return identity, err
}

// FindExternalIdentityForAccount resolves the identity under the requested
// account class; one provider subject may map independently to a user and admin.
func FindExternalIdentityForAccount(db *gorm.DB, providerType, providerName, externalID, accountType string) (ExternalIdentity, error) {
	var identity ExternalIdentity
	if providerType != "oidc" && providerType != "ldap" && providerType != "saml" || providerName == "" || externalID == "" || accountType != "user" && accountType != "server_admin" {
		return identity, ErrExternalIdentityConflict
	}
	err := db.Where("provider_type = ? AND provider_name = ? AND external_id = ? AND account_type = ?", providerType, providerName, externalID, accountType).First(&identity).Error
	return identity, err
}
