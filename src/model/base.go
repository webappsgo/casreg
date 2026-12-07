package model

import (
	"context"
	"time"

	"gorm.io/gorm"
)

// cleanModelDB starts an operation without carrying a previous query's model
// or table into the next transaction.
func cleanModelDB(db *gorm.DB) *gorm.DB {
	ctx := context.Background()
	if db != nil && db.Statement != nil && db.Statement.Context != nil {
		ctx = db.Statement.Context
	}
	return db.Session(&gorm.Session{NewDB: true, Context: ctx})
}

// Base contains common columns for all models
type Base struct {
	ID        uint           `gorm:"primarykey" json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"index" json:"deleted_at,omitempty"`
}

// Visibility levels
const (
	VisibilityPublic   = "public"
	VisibilityPrivate  = "private"
	VisibilityInternal = "internal"
	VisibilityHidden   = "hidden"
)

// User roles
const (
	RoleAdmin   = "admin"
	RoleSupport = "support"
	RoleUser    = "user"
)

// Organization roles
const (
	OrgRoleOwner  = "owner"
	OrgRoleAdmin  = "admin"
	OrgRoleMember = "member"
)

// Ticket priorities
const (
	PriorityLow      = "low"
	PriorityMedium   = "medium"
	PriorityHigh     = "high"
	PriorityCritical = "critical"
)

// Ticket statuses
const (
	StatusDraft         = "draft"
	StatusOpen          = "open"
	StatusInProgress    = "in-progress"
	StatusAwaitingUser  = "awaiting-user"
	StatusAwaitingAgent = "awaiting-agent"
	StatusResolved      = "resolved"
	StatusClosed        = "closed"
)

// Token scopes
const (
	ScopeGlobal        = "global"
	ScopeReadWrite     = "read-write"
	ScopeRead          = "read"
	ScopeAgent         = "agent"
	ScopeRegistryRead  = "registry:read"
	ScopeRegistryWrite = "registry:write"
	ScopeRegistryAdmin = "registry:admin"
	ScopeOrgRead       = "org:read"
	ScopeOrgWrite      = "org:write"
	ScopeOrgAdmin      = "org:admin"
	ScopeUserProfile   = "user:profile"
	ScopeAPIReadonly   = "api:readonly"
)
