package model

import (
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ReplicationRule describes an administrator-managed registry synchronization.
type ReplicationRule struct {
	Base
	Name          string     `gorm:"not null;uniqueIndex" json:"name"`
	Source        string     `gorm:"not null" json:"source"`
	Destination   string     `gorm:"not null" json:"destination"`
	FilterPattern string     `gorm:"not null;default:.*" json:"filter_pattern"`
	Trigger       string     `gorm:"not null" json:"trigger"`
	Enabled       bool       `gorm:"not null;default:true" json:"enabled"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastRunState  string     `gorm:"not null;default:never" json:"last_run_state"`
	LastRunError  string     `gorm:"type:text" json:"last_run_error,omitempty"`
}

func (ReplicationRule) TableName() string { return "replication_rules" }

// Validate checks the fields shared by create and update operations.
func (r *ReplicationRule) Validate() bool {
	r.Name = strings.TrimSpace(r.Name)
	r.Source = strings.TrimSpace(r.Source)
	r.Destination = strings.TrimSpace(r.Destination)
	r.FilterPattern = strings.TrimSpace(r.FilterPattern)
	if r.FilterPattern == "" {
		r.FilterPattern = ".*"
	}
	_, patternErr := regexp.Compile(r.FilterPattern)
	return r.Name != "" && len(r.Name) <= 100 && validReplicationEndpoint(r.Source) && validReplicationEndpoint(r.Destination) && patternErr == nil && (r.Trigger == "push" || r.Trigger == "schedule")
}

func validReplicationEndpoint(value string) bool {
	if value == "" || len(value) > 2048 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	if strings.HasPrefix(value, "local:") {
		return len(strings.TrimPrefix(value, "local:")) > 0
	}
	return strings.HasPrefix(value, "https://")
}

// SaveReplicationRule persists a validated rule, preserving runtime state on update.
func SaveReplicationRule(db *gorm.DB, rule *ReplicationRule) error {
	if rule == nil || !rule.Validate() {
		return gorm.ErrInvalidData
	}
	if rule.ID == 0 {
		if rule.LastRunState == "" {
			rule.LastRunState = "never"
		}
		return db.Create(rule).Error
	}
	return db.Model(&ReplicationRule{}).Where("id = ?", rule.ID).Updates(map[string]any{
		"name": rule.Name, "source": rule.Source, "destination": rule.Destination,
		"filter_pattern": rule.FilterPattern, "trigger": rule.Trigger, "enabled": rule.Enabled,
	}).Error
}
