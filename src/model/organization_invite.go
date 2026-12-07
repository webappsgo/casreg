package model

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

// OrganizationInvite is a one-time invitation to join an organization.
// Only a SHA-256 digest of the bearer token is persisted.
type OrganizationInvite struct {
	Base
	OrganizationID uint       `gorm:"not null;index:idx_org_invite_pending" json:"organization_id"`
	Email          string     `gorm:"not null;size:320;index:idx_org_invite_pending" json:"email"`
	Role           string     `gorm:"not null;size:16" json:"role"`
	TokenHash      string     `gorm:"not null;uniqueIndex" json:"-"`
	ExpiresAt      time.Time  `gorm:"not null;index" json:"expires_at"`
	AcceptedAt     *time.Time `json:"-"`
	RevokedAt      *time.Time `json:"-"`
}

func (OrganizationInvite) TableName() string { return "organization_invites" }

// OrganizationPreference stores organization-level membership defaults.
type OrganizationPreference struct {
	ID                    uint      `gorm:"primaryKey" json:"id"`
	OrganizationID        uint      `gorm:"not null;uniqueIndex" json:"organization_id"`
	DefaultMemberRole     string    `gorm:"not null;default:member;size:16" json:"default_member_role"`
	AllowInvites          bool      `gorm:"not null;default:true" json:"allow_invites"`
	Require2FA            bool      `gorm:"not null;default:false" json:"require_2fa"`
	ShowMembers           bool      `gorm:"not null;default:true" json:"show_members"`
	ShowActivity          bool      `gorm:"not null;default:true" json:"show_activity"`
	NotifyNewMember       bool      `gorm:"not null;default:true" json:"notify_new_member"`
	NotifyMemberLeave     bool      `gorm:"not null;default:true" json:"notify_member_leave"`
	NotifyRoleChange      bool      `gorm:"not null;default:true" json:"notify_role_change"`
	NotifyTokenActivity   bool      `gorm:"not null;default:true" json:"notify_token_activity"`
	NotifyActivitySummary bool      `gorm:"not null;default:false" json:"notify_activity_summary"`
	NotifyBilling         bool      `gorm:"not null;default:true" json:"notify_billing"`
	UseOwnerEmail         bool      `gorm:"not null;default:false" json:"use_owner_email"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

func (OrganizationPreference) TableName() string { return "org_preferences" }

// OrganizationSessionReference gives organization session APIs a short opaque
// identifier without exposing the user's numeric session row ID.
type OrganizationSessionReference struct {
	ID             uint      `gorm:"primaryKey" json:"-"`
	OpaqueID       string    `gorm:"not null;uniqueIndex;size:32" json:"-"`
	OrganizationID uint      `gorm:"not null;index" json:"-"`
	SessionID      uint      `gorm:"not null;index" json:"-"`
	ExpiresAt      time.Time `gorm:"not null;index" json:"-"`
	CreatedAt      time.Time `json:"-"`
}

func (OrganizationSessionReference) TableName() string { return "organization_session_references" }

func (invite *OrganizationInvite) BeforeCreate(*gorm.DB) error {
	if invite.OrganizationID == 0 || invite.Email == "" || invite.TokenHash == "" {
		return errors.New("organization invite organization, email, and token hash are required")
	}
	if invite.Role != OrgRoleMember && invite.Role != OrgRoleAdmin {
		return errors.New("organization invite role must be member or admin")
	}
	if invite.ExpiresAt.IsZero() {
		return errors.New("organization invite expiration is required")
	}
	return nil
}

func (invite OrganizationInvite) PendingAt(now time.Time) bool {
	return invite.AcceptedAt == nil && invite.RevokedAt == nil && invite.ExpiresAt.After(now)
}
