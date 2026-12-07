package handler

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const supportTicketEmailPreference = "support_ticket_updates"
const supportChatEmailPreference = "support_chat_transcripts"

func sendSupportTicketEmail(cfg *config.Config, db *gorm.DB, userID uint, email, subject, message, path, preference string) error {
	if cfg == nil || !cfg.SMTP.Enabled {
		return nil
	}
	address := strings.TrimSpace(email)
	if userID != 0 {
		var user model.User
		if err := db.First(&user, userID).Error; err != nil {
			return err
		}
		var settings model.UserPreference
		if err := db.Where("user_id = ?", userID).First(&settings).Error; err != nil {
			return nil
		}
		var values map[string]map[string]config.Bool
		if json.Unmarshal([]byte(settings.Notifications), &values) != nil || values["email"] == nil || !bool(values["email"][preference]) {
			return nil
		}
		if user.NotificationEmailVerified && user.NotificationEmail != "" {
			address = user.NotificationEmail
		} else if user.EmailVerified {
			address = user.Email
		} else {
			return nil
		}
	}
	if address == "" {
		return nil
	}
	link := ""
	if path != "" {
		link = (&PublicPages{cfg: cfg}).buildURL(nil, path)
	}
	return sendTransactionalEmail(cfg, address, subject, message, link)
}

func ticketEmailURL(ticketID uint) string {
	return "/support/tickets/" + strconv.FormatUint(uint64(ticketID), 10)
}

func emailTicketUpdate(cfg *config.Config, db *gorm.DB, ticket model.Ticket, recipient uint, subject, message string) {
	_ = sendSupportTicketEmail(cfg, db, recipient, ticket.GuestEmail, subject, message, ticketEmailURL(ticket.ID), supportTicketEmailPreference)
}
