package model

import (
	"encoding/json"
	"errors"
	"sync"
	"time"

	"gorm.io/gorm"
)

const maxStoredNotifications = 100

type NotificationEvent struct {
	Kind      string
	OwnerType string
	OwnerID   uint
	ID        uint
	Level     string
	Title     string
	Body      string
	CreatedAt time.Time
}

var notificationSubscribers = struct {
	sync.Mutex
	next  uint64
	items map[uint64]chan NotificationEvent
}{items: make(map[uint64]chan NotificationEvent)}

func SubscribeNotificationEvents() (<-chan NotificationEvent, func()) {
	notificationSubscribers.Lock()
	notificationSubscribers.next++
	id := notificationSubscribers.next
	ch := make(chan NotificationEvent, 16)
	notificationSubscribers.items[id] = ch
	notificationSubscribers.Unlock()
	return ch, func() {
		notificationSubscribers.Lock()
		delete(notificationSubscribers.items, id)
		notificationSubscribers.Unlock()
	}
}

func PublishNotificationEvent(event NotificationEvent) {
	notificationSubscribers.Lock()
	defer notificationSubscribers.Unlock()
	for _, ch := range notificationSubscribers.items {
		select {
		case ch <- event:
		default:
		}
	}
}

func PublishNotificationStateChanged(ownerType string, ownerID uint) {
	PublishNotificationEvent(NotificationEvent{Kind: "state", OwnerType: ownerType, OwnerID: ownerID})
}

// Notification represents a notification message
type Notification struct {
	Base
	UserID           uint       `gorm:"index" json:"user_id"` // 0 for system-wide notifications
	Type             string     `gorm:"not null;index" json:"type"`
	Title            string     `gorm:"not null" json:"title"`
	Message          string     `gorm:"type:text;not null" json:"message"`
	Severity         string     `gorm:"not null;default:'info'" json:"severity"`
	Category         string     `gorm:"index" json:"category"`
	IsRead           bool       `gorm:"not null;default:false;index" json:"is_read"`
	ReadAt           *time.Time `json:"read_at,omitempty"`
	Link             string     `json:"link,omitempty"`
	Metadata         string     `gorm:"type:jsonb" json:"metadata,omitempty"` // JSON metadata
	ExpiresAt        *time.Time `gorm:"index" json:"expires_at,omitempty"`
	DeliveryChannels string     `json:"delivery_channels"` // comma-separated: email,webhook,websocket,in-app

	// Relationships
	User *User `gorm:"foreignKey:UserID" json:"-"`
}

// TableName keeps regular-user notifications separate from administrator
// notifications as required by the account ownership model.
func (Notification) TableName() string { return "user_notifications" }

// AdminNotification is an administrator-owned WebUI notification.
type AdminNotification struct {
	Base
	AdminID          uint       `gorm:"not null;index" json:"admin_id"`
	Type             string     `gorm:"not null;index" json:"type"`
	Title            string     `gorm:"not null" json:"title"`
	Message          string     `gorm:"type:text;not null" json:"message"`
	Severity         string     `gorm:"not null;default:'info'" json:"severity"`
	Category         string     `gorm:"index" json:"category"`
	IsRead           bool       `gorm:"not null;default:false;index" json:"is_read"`
	ReadAt           *time.Time `json:"read_at,omitempty"`
	Link             string     `json:"link,omitempty"`
	Metadata         string     `gorm:"type:jsonb" json:"metadata,omitempty"`
	ExpiresAt        *time.Time `gorm:"index" json:"expires_at,omitempty"`
	DeliveryChannels string     `json:"delivery_channels"`
}

// TableName gives administrator notifications their independent storage.
func (AdminNotification) TableName() string { return "admin_notifications" }

// BeforeCreate rejects incomplete administrator notifications and normalizes
// their severity and delivery channel.
func (n *AdminNotification) BeforeCreate(tx *gorm.DB) error {
	if n.AdminID == 0 {
		return errors.New("administrator notification owner is required")
	}
	if err := validateNotification(n.Type, n.Title, n.Message, &n.Severity); err != nil {
		return err
	}
	if n.DeliveryChannels == "" {
		n.DeliveryChannels = DeliveryChannelInApp
	}
	return nil
}

// Notification types
const (
	NotificationTypeSecurity      = "security"
	NotificationTypeSystem        = "system"
	NotificationTypeOperational   = "operational"
	NotificationTypeAdmin         = "administrative"
	NotificationTypeSupport       = "support"
	NotificationTypeVulnerability = "vulnerability"
	NotificationTypeQuota         = "quota"
	NotificationTypeAudit         = "audit"
)

// Notification severities
const (
	NotificationSeverityInfo     = "info"
	NotificationSeverityWarning  = "warning"
	NotificationSeverityError    = "error"
	NotificationSeverityCritical = "critical"
	NotificationSeveritySuccess  = "success"
)

// Notification categories
const (
	NotificationCategoryAlert        = "alert"
	NotificationCategoryUpdate       = "update"
	NotificationCategoryAnnouncement = "announcement"
	NotificationCategoryReminder     = "reminder"
)

// Delivery channels
const (
	DeliveryChannelEmail     = "email"
	DeliveryChannelWebhook   = "webhook"
	DeliveryChannelWebSocket = "websocket"
	DeliveryChannelInApp     = "in-app"
	DeliveryChannelPush      = "push"
)

// BeforeCreate validates notification data before creation
func (n *Notification) BeforeCreate(tx *gorm.DB) error {
	if n.UserID == 0 {
		return errors.New("user notification owner is required")
	}
	if err := validateNotification(n.Type, n.Title, n.Message, &n.Severity); err != nil {
		return err
	}
	if n.DeliveryChannels == "" {
		n.DeliveryChannels = DeliveryChannelInApp
	}
	return nil
}

func validateNotification(notifType, title, message string, severity *string) error {
	if title == "" {
		return errors.New("notification title is required")
	}
	if message == "" {
		return errors.New("notification message is required")
	}

	// Validate type
	validTypes := map[string]bool{
		NotificationTypeSecurity:      true,
		NotificationTypeSystem:        true,
		NotificationTypeOperational:   true,
		NotificationTypeAdmin:         true,
		NotificationTypeSupport:       true,
		NotificationTypeVulnerability: true,
		NotificationTypeQuota:         true,
		NotificationTypeAudit:         true,
	}

	if !validTypes[notifType] {
		return errors.New("invalid notification type")
	}

	// Validate severity
	validSeverities := map[string]bool{
		NotificationSeverityInfo:     true,
		NotificationSeverityWarning:  true,
		NotificationSeverityError:    true,
		NotificationSeverityCritical: true,
		NotificationSeveritySuccess:  true,
	}

	if !validSeverities[*severity] {
		*severity = NotificationSeverityInfo
	}
	return nil
}

// MarkAsRead marks the notification as read
func (n *Notification) MarkAsRead(db *gorm.DB) error {
	if n.IsRead {
		return nil // already read
	}

	now := time.Now()
	n.IsRead = true
	n.ReadAt = &now
	return db.Save(n).Error
}

// MarkAsUnread marks the notification as unread
func (n *Notification) MarkAsUnread(db *gorm.DB) error {
	n.IsRead = false
	n.ReadAt = nil
	return db.Save(n).Error
}

// IsExpired checks if the notification has expired
func (n *Notification) IsExpired() bool {
	if n.ExpiresAt == nil {
		return false
	}
	return time.Now().After(*n.ExpiresAt)
}

// SetMetadata sets the notification metadata from a map
func (n *Notification) SetMetadata(data map[string]interface{}) error {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return err
	}
	n.Metadata = string(jsonData)
	return nil
}

// GetMetadata retrieves the notification metadata as a map
func (n *Notification) GetMetadata() (map[string]interface{}, error) {
	if n.Metadata == "" {
		return make(map[string]interface{}), nil
	}

	var data map[string]interface{}
	if err := json.Unmarshal([]byte(n.Metadata), &data); err != nil {
		return nil, err
	}

	return data, nil
}

// HasDeliveryChannel checks if the notification should be delivered via a specific channel
func (n *Notification) HasDeliveryChannel(channel string) bool {
	if n.DeliveryChannels == "" {
		return false
	}

	channels := n.GetDeliveryChannels()
	for _, ch := range channels {
		if ch == channel {
			return true
		}
	}

	return false
}

// GetDeliveryChannels returns the delivery channels as a slice
func (n *Notification) GetDeliveryChannels() []string {
	if n.DeliveryChannels == "" {
		return []string{}
	}

	return splitAndTrim(n.DeliveryChannels, ",")
}

// CreateSystemNotification creates a system-wide notification
func CreateSystemNotification(db *gorm.DB, notifType, title, message, severity string) error {
	return CreateSystemAdminNotification(db, AdminNotification{Type: notifType, Title: title, Message: message, Severity: severity, Category: NotificationCategoryAnnouncement})
}

// CreateSystemAdminNotification creates a distinct copy for each active server administrator.
func CreateSystemAdminNotification(db *gorm.DB, notification AdminNotification) error {
	var admins []ServerAdmin
	if err := db.Select("id").Where("is_active = ?", true).Find(&admins).Error; err != nil {
		return err
	}
	created := make([]AdminNotification, 0, len(admins))
	err := db.Transaction(func(tx *gorm.DB) error {
		for _, admin := range admins {
			ownerRecord := notification
			ownerRecord.ID = 0
			ownerRecord.AdminID = admin.ID
			ownerRecord.CreatedAt = time.Time{}
			ownerRecord.UpdatedAt = time.Time{}
			ownerRecord.DeletedAt = gorm.DeletedAt{}
			if err := tx.Create(&ownerRecord).Error; err != nil {
				return err
			}
			created = append(created, ownerRecord)
			if err := trimAdminNotifications(tx, admin.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		for _, record := range created {
			PublishNotificationEvent(NotificationEvent{Kind: "notification", OwnerType: "admin", OwnerID: record.AdminID, ID: record.ID, Level: record.Severity, Title: record.Title, Body: record.Message, CreatedAt: record.CreatedAt.UTC()})
		}
	}
	return err
}

// CreateUserNotification creates a notification for a specific user
func CreateUserNotification(db *gorm.DB, userID uint, notifType, title, message, severity string) error {
	notification := &Notification{
		UserID:   userID,
		Type:     notifType,
		Title:    title,
		Message:  message,
		Severity: severity,
		Category: NotificationCategoryAlert,
	}

	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(notification).Error; err != nil {
			return err
		}
		return trimUserNotifications(tx, userID)
	})
	if err == nil {
		PublishNotificationEvent(NotificationEvent{Kind: "notification", OwnerType: "user", OwnerID: userID, ID: notification.ID, Level: notification.Severity, Title: notification.Title, Body: notification.Message, CreatedAt: notification.CreatedAt.UTC()})
	}
	return err
}

func trimUserNotifications(db *gorm.DB, userID uint) error {
	var ids []uint
	if err := db.Model(&Notification{}).Where("user_id = ?", userID).Order("created_at DESC, id DESC").Offset(maxStoredNotifications).Pluck("id", &ids).Error; err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	return db.Unscoped().Where("user_id = ? AND id IN ?", userID, ids).Delete(&Notification{}).Error
}

func trimAdminNotifications(db *gorm.DB, adminID uint) error {
	var ids []uint
	if err := db.Model(&AdminNotification{}).Where("admin_id = ?", adminID).Order("created_at DESC, id DESC").Offset(maxStoredNotifications).Pluck("id", &ids).Error; err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	return db.Unscoped().Where("admin_id = ? AND id IN ?", adminID, ids).Delete(&AdminNotification{}).Error
}

// GetUnreadCount returns the count of unread notifications for a user
func GetUnreadCount(db *gorm.DB, userID uint) (int64, error) {
	var count int64
	err := db.Model(&Notification{}).
		Where("user_id = ? AND is_read = ?", userID, false).
		Where("expires_at IS NULL OR expires_at > ?", time.Now()).
		Count(&count).Error
	return count, err
}

// MarkAllAsRead marks all notifications for a user as read
func MarkAllAsRead(db *gorm.DB, userID uint) error {
	now := time.Now()
	return db.Model(&Notification{}).
		Where("user_id = ? AND is_read = ?", userID, false).
		Updates(map[string]interface{}{
			"is_read": true,
			"read_at": &now,
		}).Error
}

// DeleteExpiredNotifications deletes all expired notifications
func DeleteExpiredNotifications(db *gorm.DB) error {
	now := time.Now()
	if err := db.Where("expires_at IS NOT NULL AND expires_at < ?", now).Delete(&Notification{}).Error; err != nil {
		return err
	}
	return db.Where("expires_at IS NOT NULL AND expires_at < ?", now).Delete(&AdminNotification{}).Error
}

// Helper function to split and trim strings
func splitAndTrim(s, sep string) []string {
	parts := []string{}
	for _, part := range splitString(s, sep) {
		trimmed := trimString(part)
		if trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	return parts
}

func splitString(s, sep string) []string {
	result := []string{}
	current := ""
	for _, char := range s {
		if string(char) == sep {
			result = append(result, current)
			current = ""
		} else {
			current += string(char)
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}

func trimString(s string) string {
	// Simple trim implementation
	start := 0
	end := len(s)

	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}

	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}

	return s[start:end]
}
