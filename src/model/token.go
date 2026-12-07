package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Token represents an API token for authentication
type Token struct {
	Base
	UserID             uint       `gorm:"not null;index" json:"user_id"`
	Name               string     `gorm:"not null" json:"name"`
	Source             string     `gorm:"not null;default:local;index" json:"source"`
	SAMLNameID         string     `gorm:"size:512" json:"-"`
	SAMLSessionIndex   string     `gorm:"size:512" json:"-"`
	TokenHash          string     `gorm:"uniqueIndex;not null" json:"-"`
	Prefix             string     `gorm:"size:8" json:"-"`
	Scopes             string     `gorm:"type:text" json:"scopes"` // comma-separated scopes
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	LastUsed           *time.Time `json:"last_used,omitempty"`
	UsageCount         int64      `gorm:"default:0" json:"usage_count"`
	IsActive           bool       `gorm:"not null;default:true" json:"is_active"`
	RevokedAt          *time.Time `gorm:"index" json:"-"`
	Description        string     `gorm:"type:text" json:"description,omitempty"`
	MustChangePassword bool       `gorm:"not null;default:false" json:"-"`

	// Relationships
	User User `gorm:"foreignKey:UserID" json:"-"`
}

// GenerateToken generates a new cryptographically secure token
func GenerateToken() (string, error) {
	return GenerateTokenForRole(RoleUser)
}

func GenerateTokenForRole(role string) (string, error) {
	prefix := "usr_"
	if role == RoleAdmin {
		prefix = "adm_"
	}
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	limit := big.NewInt(int64(len(alphabet)))
	var token strings.Builder
	token.Grow(len(prefix) + 32)
	token.WriteString(prefix)
	for index := 0; index < 32; index++ {
		value, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		token.WriteByte(alphabet[value.Int64()])
	}
	return token.String(), nil
}

// GenerateUserToken always creates a user credential, independent of role names.
func GenerateUserToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	limit := big.NewInt(int64(len(alphabet)))
	var token strings.Builder
	token.Grow(36)
	token.WriteString("usr_")
	for index := 0; index < 32; index++ {
		value, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		token.WriteByte(alphabet[value.Int64()])
	}
	return token.String(), nil
}

// BeforeCreate generates a token hash before creating
func (t *Token) BeforeCreate(tx *gorm.DB) error {
	if t.Name == "" {
		return errors.New("token name is required")
	}

	// Validate scopes
	if t.Scopes == "" {
		t.Scopes = ScopeGlobal
	}

	scopes := t.GetScopesArray()
	validScopes := map[string]bool{
		ScopeGlobal:        true,
		ScopeReadWrite:     true,
		ScopeRead:          true,
		ScopeAgent:         true,
		ScopeRegistryRead:  true,
		ScopeRegistryWrite: true,
		ScopeRegistryAdmin: true,
		ScopeOrgRead:       true,
		ScopeOrgWrite:      true,
		ScopeOrgAdmin:      true,
		ScopeUserProfile:   true,
		ScopeAPIReadonly:   true,
	}

	for _, scope := range scopes {
		if !validScopes[scope] {
			return errors.New("invalid scope: " + scope)
		}
	}

	return nil
}

// SetScopes sets the token scopes from a slice
func (t *Token) SetScopes(scopes []string) {
	t.Scopes = strings.Join(scopes, ",")
}

// GetScopesArray returns the token scopes as a slice
func (t *Token) GetScopesArray() []string {
	if t.Scopes == "" {
		return []string{}
	}
	scopes := strings.Split(t.Scopes, ",")
	// Trim whitespace
	for i, s := range scopes {
		scopes[i] = strings.TrimSpace(s)
	}
	return scopes
}

// HasScope checks if the token has a specific scope
func (t *Token) HasScope(scope string) bool {
	scopes := t.GetScopesArray()
	for _, s := range scopes {
		if s == scope || s == ScopeGlobal {
			return true
		}
	}
	return false
}

// IsExpired checks if the token has expired
func (t *Token) IsExpired() bool {
	if t.ExpiresAt == nil {
		return false
	}
	return time.Now().After(*t.ExpiresAt)
}

// IsValid checks if the token is valid for use
func (t *Token) IsValid() bool {
	return t.IsActive && !t.IsExpired()
}

// RecordUsage updates the last used timestamp and usage count
func (t *Token) RecordUsage(db *gorm.DB) error {
	now := time.Now()
	t.LastUsed = &now
	t.UsageCount++
	return db.Save(t).Error
}

// Revoke deactivates the token
func (t *Token) Revoke(db *gorm.DB) error {
	t.IsActive = false
	now := time.Now().UTC()
	t.RevokedAt = &now
	return db.Save(t).Error
}

// Rotate generates a new token value while keeping the same permissions
func (t *Token) Rotate(db *gorm.DB) (string, error) {
	// Generate new token
	newToken, err := GenerateUserToken()
	if err != nil {
		return "", err
	}

	// Update token hash
	t.TokenHash = HashToken(newToken)
	t.Prefix = newToken[:8]
	t.UsageCount = 0

	if err := db.Save(t).Error; err != nil {
		return "", err
	}

	return newToken, nil
}

// HashToken creates a hash of the token for storage
func HashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// ValidateTokenScopes validates that the requested scopes are valid
func ValidateTokenScopes(scopes []string) error {
	validScopes := map[string]bool{
		ScopeGlobal:        true,
		ScopeReadWrite:     true,
		ScopeRead:          true,
		ScopeAgent:         true,
		ScopeRegistryRead:  true,
		ScopeRegistryWrite: true,
		ScopeRegistryAdmin: true,
		ScopeOrgRead:       true,
		ScopeOrgWrite:      true,
		ScopeOrgAdmin:      true,
		ScopeUserProfile:   true,
		ScopeAPIReadonly:   true,
	}

	for _, scope := range scopes {
		if !validScopes[scope] {
			return errors.New("invalid scope: " + scope)
		}
	}

	return nil
}
