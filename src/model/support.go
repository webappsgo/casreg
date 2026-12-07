package model

import (
	"errors"
	"strconv"
	"time"

	"gorm.io/gorm"
)

// SupportArticle is a versioned, searchable help article.
type SupportArticle struct {
	Base
	Slug        string     `gorm:"size:160;uniqueIndex;not null" json:"slug"`
	Title       string     `gorm:"size:200;not null;index" json:"title"`
	Category    string     `gorm:"size:100;index" json:"category"`
	Tags        []string   `gorm:"serializer:json;type:text" json:"tags"`
	Body        string     `gorm:"type:text;not null" json:"body"`
	Visibility  string     `gorm:"size:16;not null;default:public;index" json:"visibility"`
	State       string     `gorm:"size:16;not null;default:draft;index" json:"state"`
	AuthorID    uint       `gorm:"index" json:"author_id"`
	ViewCount   uint64     `gorm:"not null;default:0" json:"view_count"`
	Helpful     uint64     `gorm:"not null;default:0" json:"helpful"`
	NotHelpful  uint64     `gorm:"not null;default:0" json:"not_helpful"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
}

// SupportAgentProfile stores agent-facing preferences and presence.
type SupportAgentProfile struct {
	Base
	UserID       uint      `gorm:"uniqueIndex;not null" json:"user_id"`
	DisplayName  string    `gorm:"size:50" json:"display_name"`
	Availability string    `gorm:"size:16;not null;default:offline;index" json:"availability"`
	SupportMode  bool      `gorm:"not null;default:false" json:"support_mode"`
	Specialties  []string  `gorm:"serializer:json;type:text" json:"specialties"`
	LastActivity time.Time `json:"last_activity"`
}

// SupportCannedResponse stores system or personal agent response templates.
type SupportCannedResponse struct {
	Base
	OwnerID  uint   `gorm:"index" json:"owner_id"`
	Scope    string `gorm:"size:16;not null;default:personal;index" json:"scope"`
	Category string `gorm:"size:100;index" json:"category"`
	Title    string `gorm:"size:200;not null" json:"title"`
	Content  string `gorm:"type:text;not null" json:"content"`
	Active   bool   `gorm:"not null;default:true;index" json:"active"`
}

// SupportChatSession stores a durable chat transcript and participant state.
type SupportChatSession struct {
	Base
	UserID        uint       `gorm:"index" json:"user_id"`
	AgentID       *uint      `gorm:"index" json:"agent_id,omitempty"`
	Topic         string     `gorm:"size:200" json:"topic,omitempty"`
	Status        string     `gorm:"size:16;not null;default:open;index" json:"status"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	LastMessageAt time.Time  `gorm:"index" json:"last_message_at"`
}

// SupportChatMessage is a message in a support chat transcript.
type SupportChatMessage struct {
	Base
	SessionID uint   `gorm:"not null;index" json:"session_id"`
	UserID    uint   `gorm:"not null;index" json:"user_id"`
	Body      string `gorm:"type:text;not null" json:"body"`
}

// TicketAttachment records an uploaded file without exposing storage paths.
type TicketAttachment struct {
	Base
	TicketID  uint   `gorm:"not null;index" json:"ticket_id"`
	CommentID uint   `gorm:"index" json:"comment_id,omitempty"`
	OwnerID   uint   `gorm:"not null;index" json:"owner_id"`
	Name      string `gorm:"size:255;not null" json:"name"`
	MediaType string `gorm:"size:127;not null" json:"media_type"`
	Size      int64  `gorm:"not null" json:"size"`
	Digest    string `gorm:"size:128;not null;uniqueIndex" json:"digest"`
}

// GuestSupportTicket binds a guest ticket to a verified email address.
type GuestSupportTicket struct {
	Base
	TicketID   uint       `gorm:"not null;uniqueIndex" json:"ticket_id"`
	Email      string     `gorm:"size:320;not null;index" json:"-"`
	TokenHash  string     `gorm:"size:64;not null;uniqueIndex" json:"-"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	ExpiresAt  time.Time  `gorm:"index" json:"expires_at"`
}

// ProcessSupportSLA escalates overdue tickets, warns near deadlines, and auto-closes old resolutions.
// Call it from the support scheduler at a short, regular interval.
func ProcessSupportSLA(db *gorm.DB, now time.Time, autoCloseDays ...int) error {
	if db == nil {
		return gorm.ErrInvalidDB
	}
	now = now.UTC()
	closeDays := 7
	if len(autoCloseDays) > 0 && autoCloseDays[0] > 0 {
		closeDays = autoCloseDays[0]
	}
	var tickets []Ticket
	if err := db.Where("status IN ?", []string{StatusOpen, StatusInProgress, StatusAwaitingAgent, StatusAwaitingUser, StatusResolved}).Find(&tickets).Error; err != nil {
		return err
	}
	for i := range tickets {
		ticket := &tickets[i]
		if ticket.Status == StatusResolved && ticket.ResolvedAt != nil && !ticket.ResolvedAt.Add(time.Duration(closeDays)*24*time.Hour).After(now) {
			if err := ticket.Close(db); err != nil {
				return err
			}
			if err := CreateAuditLog(db, 0, "ticket.auto_closed", AuditEntityTicket, ticket.ID, ticket.Title, "Resolved ticket automatically closed after seven days", "", AuditCategoryData); err != nil {
				return err
			}
			continue
		}
		if ticket.Status == StatusAwaitingUser || ticket.Status == StatusResolved {
			continue
		}
		firstResponse, resolution := slaDurations(ticket.Priority)
		var firstAgentReply TicketComment
		replyErr := db.Joins("JOIN users ON users.id = ticket_comments.user_id").Where("ticket_comments.ticket_id = ? AND users.role IN ? AND ticket_comments.is_internal = ?", ticket.ID, []string{RoleSupport, RoleAdmin}, false).Order("ticket_comments.created_at ASC").First(&firstAgentReply).Error
		deadline := ticket.CreatedAt.Add(firstResponse)
		window := firstResponse
		if replyErr == nil {
			deadline = firstAgentReply.CreatedAt.Add(resolution)
			window = resolution
		}
		if replyErr != nil && !errors.Is(replyErr, gorm.ErrRecordNotFound) {
			return replyErr
		}
		if deadline.After(now) && deadline.Sub(now) > window/5 {
			continue
		}
		kind := "warning"
		if !deadline.After(now) {
			kind = "breached"
		}
		var count int64
		if err := db.Model(&AuditLog{}).Where("entity_type = ? AND entity_id = ? AND action = ?", AuditEntityTicket, ticket.ID, "ticket.sla."+kind).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		if kind == "breached" {
			ticket.Priority = escalatedPriority(ticket.Priority)
			if err := db.Model(ticket).Update("priority", ticket.Priority).Error; err != nil {
				return err
			}
		}
		if err := CreateAuditLog(db, 0, "ticket.sla."+kind, AuditEntityTicket, ticket.ID, ticket.Title, "Support ticket SLA "+kind, "", AuditCategoryData); err != nil {
			return err
		}
		var agents []User
		if err := db.Where("role IN ? AND is_active = ?", []string{RoleSupport, RoleAdmin}, true).Find(&agents).Error; err != nil {
			return err
		}
		for _, agent := range agents {
			if err := CreateUserNotification(db, agent.ID, NotificationTypeSupport, "Support SLA "+kind, "Ticket #"+uintString(ticket.ID)+" requires attention.", map[string]string{"warning": NotificationSeverityWarning, "breached": NotificationSeverityCritical}[kind]); err != nil {
				return err
			}
		}
	}
	return nil
}

func slaDurations(priority string) (time.Duration, time.Duration) {
	switch priority {
	case PriorityCritical:
		return time.Hour, 4 * time.Hour
	case PriorityHigh:
		return 4 * time.Hour, 24 * time.Hour
	case PriorityLow:
		return 72 * time.Hour, 7 * 24 * time.Hour
	default:
		return 24 * time.Hour, 3 * 24 * time.Hour
	}
}

func escalatedPriority(priority string) string {
	switch priority {
	case PriorityLow:
		return PriorityMedium
	case PriorityMedium:
		return PriorityHigh
	case PriorityHigh:
		return PriorityCritical
	default:
		return PriorityCritical
	}
}

func uintString(value uint) string {
	if value == 0 {
		return "0"
	}
	var buffer [20]byte
	i := len(buffer)
	for value > 0 {
		i--
		buffer[i] = byte('0' + value%10)
		value /= 10
	}
	return string(buffer[i:])
}

// ProcessSupportChatTimeouts warns near the configured limit and closes inactive chats at the limit.
func ProcessSupportChatTimeouts(db *gorm.DB, now time.Time, timeoutMinutes ...int) error {
	if db == nil {
		return gorm.ErrInvalidDB
	}
	now = now.UTC()
	timeout := 15
	if len(timeoutMinutes) > 0 && timeoutMinutes[0] > 0 {
		timeout = timeoutMinutes[0]
	}
	if timeout < 2 {
		timeout = 2
	}
	endAfter := time.Duration(timeout) * time.Minute
	warnAfter := endAfter * 2 / 3
	var sessions []SupportChatSession
	if err := db.Where("status = ? AND last_message_at <= ?", "open", now.Add(-warnAfter)).Find(&sessions).Error; err != nil {
		return err
	}
	for i := range sessions {
		session := &sessions[i]
		age := now.Sub(session.LastMessageAt)
		if age >= endAfter {
			if err := db.Model(session).Where("status = ?", "open").Updates(map[string]any{"status": "ended", "ended_at": now}).Error; err != nil {
				return err
			}
			if err := CreateAuditLog(db, 0, "chat.auto_ended", AuditEntitySystem, session.ID, "support chat", "Chat ended after "+strconv.Itoa(timeout)+" minutes of inactivity", "", AuditCategoryData); err != nil {
				return err
			}
			for _, userID := range []uint{session.UserID, nonzeroID(session.AgentID)} {
				if userID > 0 {
					if err := CreateUserNotification(db, userID, NotificationTypeSupport, "Support chat ended", "An inactive support chat was ended. The transcript is saved.", NotificationSeverityInfo); err != nil {
						return err
					}
				}
			}
			continue
		}
		var count int64
		if err := db.Model(&AuditLog{}).Where("entity_type = ? AND entity_id = ? AND action = ?", AuditEntitySystem, session.ID, "chat.timeout_warning").Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		if err := CreateAuditLog(db, 0, "chat.timeout_warning", AuditEntitySystem, session.ID, "support chat", "Chat inactivity warning issued", "", AuditCategoryData); err != nil {
			return err
		}
		for _, userID := range []uint{session.UserID, nonzeroID(session.AgentID)} {
			if userID > 0 {
				if err := CreateUserNotification(db, userID, NotificationTypeSupport, "Support chat is inactive", "A support chat will end after "+strconv.Itoa(timeout)+" minutes without a message.", NotificationSeverityWarning); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func nonzeroID(value *uint) uint {
	if value == nil {
		return 0
	}
	return *value
}
