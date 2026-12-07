package model

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

const (
	InviteKindUser   = "user"
	InviteKindServer = "server"
)

// Invite stores a one-time hash-only user or server-administrator invitation.
type Invite struct {
	Base
	Kind             string     `gorm:"not null;index;size:16" json:"kind"`
	Username         string     `gorm:"size:64;index" json:"username,omitempty"`
	TokenHash        string     `gorm:"not null;uniqueIndex;size:64" json:"-"`
	RevealCiphertext string     `gorm:"type:text" json:"-"`
	MaxUses          int        `gorm:"not null;default:1" json:"max_uses"`
	UseCount         int        `gorm:"not null;default:0" json:"use_count"`
	ExpiresAt        *time.Time `gorm:"index" json:"expires_at,omitempty"`
	CreatedBy        uint       `gorm:"not null;index" json:"created_by"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	UsedAt           *time.Time `json:"used_at,omitempty"`
}

func (Invite) TableName() string { return "invites" }

func (invite *Invite) BeforeCreate(*gorm.DB) error {
	if (invite.Kind != InviteKindUser && invite.Kind != InviteKindServer) || invite.TokenHash == "" || invite.CreatedBy == 0 || invite.MaxUses < 0 {
		return errors.New("invite kind, token hash, creator, or use limit is invalid")
	}
	if invite.Kind == InviteKindUser && (invite.Username == "" || invite.MaxUses != 1 || invite.ExpiresAt == nil) {
		return errors.New("user invites require a username, one use, and an expiration")
	}
	if invite.Kind == InviteKindServer && invite.Username != "" {
		return errors.New("server invites cannot be bound to a username")
	}
	return nil
}

func (invite Invite) ValidAt(now time.Time) bool {
	return invite.RevokedAt == nil && invite.UsedAt == nil && (invite.ExpiresAt == nil || invite.ExpiresAt.After(now)) && (invite.MaxUses == 0 || invite.UseCount < invite.MaxUses)
}
