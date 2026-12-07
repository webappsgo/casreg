package model

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"time"

	"gorm.io/gorm"
)

// OrganizationToken is a bearer credential owned by an organization.
type OrganizationToken struct {
	Base
	OrganizationID uint       `gorm:"not null;index" json:"organization_id"`
	Name           string     `gorm:"not null;size:80" json:"name"`
	TokenHash      string     `gorm:"uniqueIndex;not null" json:"-"`
	Prefix         string     `gorm:"not null;size:8" json:"prefix"`
	Scope          string     `gorm:"not null;size:16" json:"scope"`
	ExpiresAt      *time.Time `gorm:"index" json:"expires_at,omitempty"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	RevokedAt      *time.Time `gorm:"index" json:"-"`
}

func (OrganizationToken) TableName() string { return "organization_tokens" }

func (token *OrganizationToken) BeforeCreate(*gorm.DB) error {
	if token.OrganizationID == 0 || strings.TrimSpace(token.Name) == "" || token.TokenHash == "" {
		return errors.New("organization token organization, name, and hash are required")
	}
	if !ValidOrganizationTokenScope(token.Scope) {
		return errors.New("organization token scope is invalid")
	}
	return nil
}

func (token OrganizationToken) IsActiveAt(now time.Time) bool {
	return token.RevokedAt == nil && (token.ExpiresAt == nil || token.ExpiresAt.After(now))
}

func ValidOrganizationTokenScope(scope string) bool {
	switch scope {
	case ScopeGlobal, ScopeReadWrite, ScopeRead, ScopeAgent:
		return true
	default:
		return false
	}
}

func GenerateOrganizationToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	limit := big.NewInt(int64(len(alphabet)))
	var token strings.Builder
	token.Grow(36)
	token.WriteString("org_")
	for index := 0; index < 32; index++ {
		value, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		token.WriteByte(alphabet[value.Int64()])
	}
	return token.String(), nil
}
