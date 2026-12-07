package model

import (
	"errors"
	"strconv"
	"time"

	"gorm.io/gorm"
)

// Ticket represents a support ticket
type Ticket struct {
	Base
	UserID      uint       `gorm:"not null;index" json:"user_id"`
	Title       string     `gorm:"not null" json:"title"`
	Description string     `gorm:"type:text;not null" json:"description"`
	Status      string     `gorm:"not null;default:'open'" json:"status"`
	Priority    string     `gorm:"not null;default:'medium'" json:"priority"`
	Category    string     `json:"category,omitempty"`
	Tags        []string   `gorm:"serializer:json;type:text" json:"tags"`
	BotMetadata string     `gorm:"type:text" json:"bot_metadata,omitempty"`
	Resolution  string     `gorm:"type:text" json:"resolution,omitempty"`
	TimeSpent   int        `gorm:"not null;default:0" json:"time_spent"`
	AssignedTo  *uint      `gorm:"index" json:"assigned_to,omitempty"`
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
	ClosedAt    *time.Time `json:"closed_at,omitempty"`
	ReopenedAt  *time.Time `json:"reopened_at,omitempty"`
	GuestEmail  string     `gorm:"size:320;index" json:"-"`

	// Relationships
	User     User            `gorm:"foreignKey:UserID" json:"-"`
	Assignee *User           `gorm:"foreignKey:AssignedTo" json:"-"`
	Comments []TicketComment `gorm:"foreignKey:TicketID;constraint:OnDelete:CASCADE" json:"-"`
}

// TicketComment represents a comment on a ticket
type TicketComment struct {
	Base
	TicketID     uint       `gorm:"not null;index" json:"ticket_id"`
	UserID       uint       `gorm:"not null;index" json:"user_id"`
	Comment      string     `gorm:"type:text;not null" json:"comment"`
	IsInternal   bool       `gorm:"not null;default:false" json:"is_internal"` // staff-only comments
	IsResolution bool       `gorm:"not null;default:false" json:"is_resolution"`
	EditedAt     *time.Time `json:"edited_at,omitempty"`
	Attachments  []string   `gorm:"serializer:json;type:text" json:"attachments"`

	// Relationships
	Ticket Ticket `gorm:"foreignKey:TicketID" json:"-"`
	User   User   `gorm:"foreignKey:UserID" json:"-"`
}

// Ticket categories
const (
	TicketCategoryTechnical = "technical-issue"
	TicketCategoryFeature   = "feature-request"
	TicketCategoryAccount   = "account-management"
	TicketCategoryBilling   = "billing-inquiry"
	TicketCategorySecurity  = "security-concern"
	TicketCategoryGeneral   = "general-question"
	TicketCategoryVerify    = "verification-request"
	TicketCategoryAbuse     = "abuse-report"
)

// BeforeCreate validates ticket data before creation
func (t *Ticket) BeforeCreate(tx *gorm.DB) error {
	if t.Title == "" && t.Status != StatusDraft {
		return errors.New("ticket title is required")
	}

	if t.Description == "" && t.Status != StatusDraft {
		return errors.New("ticket description is required")
	}

	// Validate status
	validStatuses := map[string]bool{
		StatusDraft:         true,
		StatusOpen:          true,
		StatusInProgress:    true,
		StatusAwaitingUser:  true,
		StatusAwaitingAgent: true,
		StatusResolved:      true,
		StatusClosed:        true,
	}

	if !validStatuses[t.Status] {
		t.Status = StatusOpen
	}

	// Validate priority
	validPriorities := map[string]bool{
		PriorityLow:      true,
		PriorityMedium:   true,
		PriorityHigh:     true,
		PriorityCritical: true,
	}

	if !validPriorities[t.Priority] {
		t.Priority = PriorityMedium
	}

	// Validate category
	validCategories := map[string]bool{
		TicketCategoryTechnical: true,
		TicketCategoryFeature:   true,
		TicketCategoryAccount:   true,
		TicketCategoryBilling:   true,
		TicketCategorySecurity:  true,
		TicketCategoryGeneral:   true,
		TicketCategoryVerify:    true,
		TicketCategoryAbuse:     true,
	}

	if t.Category != "" && !validCategories[t.Category] {
		t.Category = TicketCategoryGeneral
	}

	return nil
}

// BeforeCreate validates comment data before creation
func (tc *TicketComment) BeforeCreate(tx *gorm.DB) error {
	if tc.Comment == "" {
		return errors.New("comment cannot be empty")
	}
	return nil
}

// UpdateStatus updates the ticket status and related timestamps
func (t *Ticket) UpdateStatus(db *gorm.DB, newStatus string) error {
	validStatuses := map[string]bool{
		StatusDraft:         true,
		StatusOpen:          true,
		StatusInProgress:    true,
		StatusAwaitingUser:  true,
		StatusAwaitingAgent: true,
		StatusResolved:      true,
		StatusClosed:        true,
	}

	if !validStatuses[newStatus] || !validTicketTransition(t.Status, newStatus) {
		return errors.New("invalid status")
	}

	previousStatus := t.Status
	t.Status = newStatus

	now := time.Now().UTC()
	if newStatus == StatusResolved && t.ResolvedAt == nil {
		t.ResolvedAt = &now
	}

	if newStatus == StatusClosed && t.ClosedAt == nil {
		t.ClosedAt = &now
	}
	if newStatus == StatusOpen || newStatus == StatusAwaitingAgent {
		t.ResolvedAt = nil
		t.ClosedAt = nil
	}

	if err := db.Save(t).Error; err != nil {
		return err
	}
	if previousStatus != newStatus {
		_ = CreateAuditLog(db, 0, "ticket.status_changed", AuditEntityTicket, t.ID, t.Title, "Ticket status changed from "+previousStatus+" to "+newStatus, "", AuditCategoryData)
		if t.UserID != 0 {
			_ = CreateUserNotification(db, t.UserID, NotificationTypeSupport, "Support ticket status changed", "Ticket #"+strconv.FormatUint(uint64(t.ID), 10)+" is now "+newStatus+".", NotificationSeverityInfo)
		}
	}
	return nil
}

func (t *Ticket) CanTransition(status string) bool {
	return validTicketTransition(t.Status, status)
}

// Assign assigns the ticket to a user
func (t *Ticket) Assign(db *gorm.DB, userID uint) error {
	// Verify user exists
	var user User
	if err := db.First(&user, userID).Error; err != nil {
		return errors.New("user not found")
	}

	t.AssignedTo = &userID

	if validTicketTransition(t.Status, StatusInProgress) {
		t.Status = StatusInProgress
	}

	return db.Save(t).Error
}

// Unassign removes the assignment from the ticket
func (t *Ticket) Unassign(db *gorm.DB) error {
	t.AssignedTo = nil
	return db.Save(t).Error
}

// AddComment adds a comment to the ticket
func (t *Ticket) AddComment(db *gorm.DB, userID uint, comment string, isInternal bool) (*TicketComment, error) {
	var created TicketComment
	err := db.Transaction(func(tx *gorm.DB) error {
		if t.Status == StatusClosed {
			return errors.New("closed tickets are read-only")
		}
		created = TicketComment{TicketID: t.ID, UserID: userID, Comment: comment, IsInternal: isInternal}
		if err := tx.Create(&created).Error; err != nil {
			return err
		}
		if isInternal {
			return nil
		}
		var author User
		if err := tx.First(&author, userID).Error; err != nil {
			return err
		}
		next := ""
		if author.IsAdmin() || author.IsSupport() {
			if validTicketTransition(t.Status, StatusAwaitingUser) {
				next = StatusAwaitingUser
			}
		} else if t.Status == StatusAwaitingUser {
			next = StatusAwaitingAgent
		}
		if next == "" {
			return nil
		}
		if err := t.UpdateStatus(tx, next); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !isInternal {
		var author User
		if db.Select("id", "role").First(&author, userID).Error == nil {
			notifyUser := t.UserID
			if author.IsAdmin() || author.IsSupport() {
				if t.AssignedTo != nil {
					notifyUser = *t.AssignedTo
				}
			}
			if notifyUser != 0 && notifyUser != userID {
				_ = CreateUserNotification(db, notifyUser, NotificationTypeSupport, "Support ticket updated", "A new reply was added to ticket #"+strconv.FormatUint(uint64(t.ID), 10)+".", NotificationSeverityInfo)
			}
			_ = CreateAuditLog(db, userID, "ticket.commented", AuditEntityTicket, t.ID, t.Title, "Ticket comment added", "", AuditCategoryData)
		}
	}
	return &created, nil
}

// Resolve marks the ticket as resolved with a resolution comment
func (t *Ticket) Resolve(db *gorm.DB, userID uint, resolutionComment string) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if t.Status == StatusResolved || !validTicketTransition(t.Status, StatusResolved) {
			return errors.New("ticket cannot be resolved in its current state")
		}
		tc := &TicketComment{TicketID: t.ID, UserID: userID, Comment: resolutionComment, IsResolution: true}
		if err := tx.Create(tc).Error; err != nil {
			return err
		}
		t.Resolution = resolutionComment
		return t.UpdateStatus(tx, StatusResolved)
	})
}

// Close marks the ticket as closed
func (t *Ticket) Close(db *gorm.DB) error {
	return t.UpdateStatus(db, StatusClosed)
}

// Reopen reopens a closed or resolved ticket
func (t *Ticket) Reopen(db *gorm.DB) error {
	if t.Status != StatusResolved && t.Status != StatusClosed {
		return errors.New("ticket is not resolved or closed")
	}
	now := time.Now().UTC()
	t.ReopenedAt = &now
	switch t.Priority {
	case PriorityLow:
		t.Priority = PriorityMedium
	case PriorityMedium:
		t.Priority = PriorityHigh
	case PriorityHigh:
		t.Priority = PriorityCritical
	}
	t.ResolvedAt = nil
	t.ClosedAt = nil
	return t.UpdateStatus(db, StatusOpen)
}

// GetComments retrieves all comments for the ticket
func (t *Ticket) GetComments(db *gorm.DB, includeInternal bool) ([]TicketComment, error) {
	var comments []TicketComment
	query := db.Where("ticket_id = ?", t.ID).Order("created_at ASC")

	if !includeInternal {
		query = query.Where("is_internal = ?", false)
	}

	err := query.Find(&comments).Error
	return comments, err
}

// IsOpen returns true if the ticket is open or in progress
func (t *Ticket) IsOpen() bool {
	return t.Status == StatusOpen || t.Status == StatusInProgress
}

// IsClosed returns true if the ticket is closed or resolved
func (t *Ticket) IsClosed() bool {
	return t.Status == StatusClosed
}

func (t *Ticket) IsResolved() bool {
	return t.Status == StatusResolved
}

func validTicketTransition(current, next string) bool {
	if current == next {
		return true
	}
	switch next {
	case StatusOpen:
		return current == StatusDraft || current == StatusResolved || current == StatusClosed || current == StatusAwaitingAgent
	case StatusInProgress:
		return current == StatusOpen || current == StatusAwaitingAgent
	case StatusAwaitingUser:
		return current == StatusInProgress || current == StatusAwaitingAgent
	case StatusAwaitingAgent:
		return current == StatusAwaitingUser
	case StatusResolved:
		return current != StatusDraft && current != StatusClosed
	case StatusClosed:
		return current == StatusResolved || current == StatusOpen || current == StatusInProgress || current == StatusAwaitingUser || current == StatusAwaitingAgent
	default:
		return false
	}
}
