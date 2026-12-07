package model

import (
	"time"
)

// ServerSetupProgress records the ordered first-run wizard state.
type ServerSetupProgress struct {
	ID                       uint       `gorm:"primaryKey" json:"-"`
	Step                     int        `gorm:"not null;default:1" json:"step"`
	AdminID                  uint       `json:"admin_id"`
	AdminTokenCreated        bool       `gorm:"not null;default:false" json:"-"`
	GeneratedPasswordHash    string     `gorm:"not null;default:''" json:"-"`
	ApplicationName          string     `gorm:"not null;default:''" json:"application_name"`
	Domain                   string     `gorm:"not null;default:''" json:"domain"`
	Mode                     string     `gorm:"not null;default:production" json:"mode"`
	Timezone                 string     `gorm:"not null;default:UTC" json:"timezone"`
	BackupPasswordCiphertext string     `gorm:"type:text" json:"-"`
	TwoFactorEnabled         bool       `gorm:"not null;default:false" json:"two_factor_enabled"`
	TLSConfigured            bool       `gorm:"not null;default:false" json:"tls_configured"`
	MultiUserEnabled         bool       `gorm:"not null;default:false" json:"multi_user_enabled"`
	ServicesConfigured       bool       `gorm:"not null;default:false" json:"-"`
	CompletedAt              *time.Time `json:"completed_at,omitempty"`
	UpdatedAt                time.Time  `json:"updated_at"`
}

// ServerAdminAPIToken stores only a hash of a one-time-disclosed admin token.
type ServerAdminAPIToken struct {
	Base
	AdminID            uint       `gorm:"not null;index" json:"admin_id"`
	Name               string     `gorm:"not null" json:"name"`
	Source             string     `gorm:"not null;default:local;index" json:"source"`
	TokenHash          string     `gorm:"uniqueIndex;not null" json:"-"`
	Prefix             string     `gorm:"size:8" json:"-"`
	Scopes             string     `gorm:"not null;default:global" json:"scopes"`
	IsActive           bool       `gorm:"not null;default:true" json:"is_active"`
	RevokedAt          *time.Time `gorm:"index" json:"-"`
	ExpiresAt          *time.Time `gorm:"index" json:"expires_at,omitempty"`
	LastUsed           *time.Time `json:"last_used,omitempty"`
	MustChangePassword bool       `gorm:"not null;default:false" json:"-"`
}
