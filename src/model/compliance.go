package model

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

type BreachStatus string

const (
	BreachDetected      BreachStatus = "detected"
	BreachInvestigating BreachStatus = "investigating"
	BreachContained     BreachStatus = "contained"
	BreachNotifying     BreachStatus = "notifying"
	BreachRemediated    BreachStatus = "remediated"
	BreachResolved      BreachStatus = "resolved"
)

type BreachEvent struct {
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	Detail string    `json:"detail,omitempty"`
}

type Breach struct {
	Base
	BreachID         string        `gorm:"uniqueIndex;not null" json:"id"`
	Status           BreachStatus  `gorm:"index;not null" json:"status"`
	Severity         string        `gorm:"index;not null" json:"severity"`
	Type             string        `gorm:"not null" json:"type"`
	Summary          string        `gorm:"not null" json:"summary"`
	Description      string        `gorm:"type:text;not null" json:"description"`
	OccurredAt       time.Time     `gorm:"not null" json:"occurred_at"`
	DiscoveredAt     time.Time     `gorm:"not null;index" json:"discovered_at"`
	DetectedBy       string        `gorm:"not null" json:"detected_by"`
	DetectionMethod  string        `gorm:"not null" json:"detection_method"`
	AffectedDataJSON string        `gorm:"type:text;not null" json:"-"`
	AffectedCount    int           `gorm:"not null;default:0" json:"affected_count"`
	ContainedAt      *time.Time    `json:"contained_at,omitempty"`
	NotifiedAt       *time.Time    `json:"notified_at,omitempty"`
	ResolvedAt       *time.Time    `json:"resolved_at,omitempty"`
	Containment      string        `gorm:"type:text" json:"containment"`
	RootCause        string        `gorm:"type:text" json:"root_cause"`
	Remediation      string        `gorm:"type:text" json:"remediation"`
	ComplianceJSON   string        `gorm:"type:text;not null" json:"-"`
	NotifyDeadline   time.Time     `gorm:"not null" json:"notify_deadline"`
	TimelineJSON     string        `gorm:"type:text;not null" json:"-"`
	AffectedData     []string      `gorm:"-" json:"affected_data"`
	Compliance       []string      `gorm:"-" json:"compliance"`
	Timeline         []BreachEvent `gorm:"-" json:"timeline"`
}

func (b *Breach) BeforeCreate(*gorm.DB) error {
	if b.BreachID == "" {
		b.BreachID = uuid.NewString()
	}
	return b.syncJSON()
}

func (b *Breach) BeforeSave(*gorm.DB) error { return b.syncJSON() }

func (b *Breach) AfterFind(*gorm.DB) error {
	if b.AffectedDataJSON != "" {
		if err := json.Unmarshal([]byte(b.AffectedDataJSON), &b.AffectedData); err != nil {
			return err
		}
	}
	if b.ComplianceJSON != "" {
		if err := json.Unmarshal([]byte(b.ComplianceJSON), &b.Compliance); err != nil {
			return err
		}
	}
	if b.TimelineJSON != "" {
		if err := json.Unmarshal([]byte(b.TimelineJSON), &b.Timeline); err != nil {
			return err
		}
	}
	return nil
}

func (b *Breach) syncJSON() error {
	var err error
	if b.AffectedData == nil {
		b.AffectedData = []string{}
	}
	if b.Compliance == nil {
		b.Compliance = []string{}
	}
	if b.Timeline == nil {
		b.Timeline = []BreachEvent{}
	}
	if b.AffectedDataJSON, err = marshalJSON(b.AffectedData); err != nil {
		return err
	}
	if b.ComplianceJSON, err = marshalJSON(b.Compliance); err != nil {
		return err
	}
	b.TimelineJSON, err = marshalJSON(b.Timeline)
	return err
}

func marshalJSON(value any) (string, error) {
	data, err := json.Marshal(value)
	return string(data), err
}

type BreachNotification struct {
	Base
	BreachID string     `gorm:"index:idx_breach_notification_user,unique;not null" json:"-"`
	UserID   uint       `gorm:"index:idx_breach_notification_user,unique;not null" json:"-"`
	Status   string     `gorm:"index;not null;default:queued" json:"status"`
	QueuedAt time.Time  `gorm:"not null" json:"queued_at"`
	SentAt   *time.Time `json:"sent_at,omitempty"`
	Error    string     `gorm:"type:text" json:"-"`
}

type ComplianceReport struct {
	Base
	ReportID    string    `gorm:"uniqueIndex;not null" json:"id"`
	Standard    string    `gorm:"index;not null" json:"standard"`
	Status      string    `gorm:"index;not null" json:"status"`
	Snapshot    string    `gorm:"type:text;not null" json:"-"`
	CreatedBy   uint      `gorm:"not null" json:"-"`
	GeneratedAt time.Time `gorm:"not null" json:"generated_at"`
}

type BackupRecord struct {
	Base
	BackupID   string    `gorm:"uniqueIndex;not null" json:"id"`
	Filename   string    `gorm:"not null" json:"filename"`
	Type       string    `gorm:"not null" json:"type"`
	Size       int64     `gorm:"not null" json:"size"`
	SHA256     string    `gorm:"not null" json:"sha256"`
	SnapshotAt time.Time `gorm:"not null" json:"snapshot_at"`
	BaseBackup string    `json:"base_backup,omitempty"`
	Verified   bool      `gorm:"not null;default:false" json:"verified"`
}

// DeliverBreachNotifications processes queued notices. The callback is the only
// caller-facing surface that receives a recipient identity.
func DeliverBreachNotifications(db *gorm.DB, deliver func(User, Breach) error, limit int) (int, error) {
	if db == nil || deliver == nil {
		return 0, errors.New("database and delivery function are required")
	}
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	var queued []BreachNotification
	if err := db.Where("status = ?", "queued").Order("queued_at ASC").Limit(limit).Find(&queued).Error; err != nil {
		return 0, err
	}
	delivered := 0
	for _, item := range queued {
		var user User
		if err := db.Where("id = ? AND is_active = ? AND status = ? AND deleted_at IS NULL", item.UserID, true, "active").First(&user).Error; err != nil {
			if err := db.Model(&item).Updates(map[string]any{"status": "failed", "error": "recipient_unavailable"}).Error; err != nil {
				return delivered, err
			}
			continue
		}
		if user.NotificationEmailVerified && user.NotificationEmail != "" {
			user.Email = user.NotificationEmail
		} else if !user.EmailVerified || user.Email == "" {
			if err := db.Model(&item).Updates(map[string]any{"status": "failed", "error": "recipient_unavailable"}).Error; err != nil {
				return delivered, err
			}
			continue
		}
		var breach Breach
		if err := db.Where("breach_id = ?", item.BreachID).First(&breach).Error; err != nil {
			return delivered, err
		}
		if err := deliver(user, breach); err != nil {
			if updateErr := db.Model(&item).Updates(map[string]any{"status": "failed", "error": "delivery_failed"}).Error; updateErr != nil {
				return delivered, updateErr
			}
			continue
		}
		now := time.Now().UTC()
		if err := db.Model(&item).Updates(map[string]any{"status": "sent", "sent_at": now, "error": ""}).Error; err != nil {
			return delivered, err
		}
		delivered++
	}
	return delivered, nil
}
