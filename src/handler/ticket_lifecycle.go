package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func UpdateTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	type request struct {
		Title       *string `json:"title"`
		Description *string `json:"description"`
		Category    *string `json:"category"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		if !user.IsAdmin() && (ticket.UserID != user.ID || ticket.AssignedTo != nil || ticket.Status != model.StatusOpen) {
			writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
			return
		}
		var input request
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Ticket details are invalid", nil)
			return
		}
		if input.Title != nil {
			ticket.Title = strings.TrimSpace(*input.Title)
		}
		if input.Description != nil {
			ticket.Description = strings.TrimSpace(*input.Description)
		}
		if input.Category != nil {
			ticket.Category = strings.TrimSpace(*input.Category)
		}
		maxChars := 10000
		if cfg != nil && cfg.Support.MaxTicketChars > 0 {
			maxChars = cfg.Support.MaxTicketChars
		}
		if ticket.Title == "" || len(ticket.Title) > 200 || ticket.Description == "" || len(ticket.Description) > maxChars || !validTicketCategory(ticket.Category) {
			writeError(w, r, http.StatusBadRequest, "INVALID_TICKET", "Ticket title, description, or category is invalid", nil)
			return
		}
		if err := db.Save(&ticket).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update ticket", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, ticket)
	}
}

func DeleteTicket(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || !user.IsAdmin() {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator access required", nil)
			return
		}
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		_ = model.CreateAuditLog(db, user.ID, "ticket.deleted", model.AuditEntityTicket, ticket.ID, ticket.Title, "Support ticket deleted by administrator", "", model.AuditCategoryData)
		if err := db.Delete(&ticket).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete ticket", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

func EditTicketComment(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		comment, ok := ticketCommentForRequest(w, r, db, ticket.ID)
		if !ok {
			return
		}
		if user == nil || comment.UserID != user.ID {
			writeError(w, r, http.StatusNotFound, "COMMENT_NOT_FOUND", "Comment does not exist", nil)
			return
		}
		if time.Since(comment.CreatedAt) > 5*time.Minute {
			writeError(w, r, http.StatusConflict, "COMMENT_EDIT_EXPIRED", "The comment edit window has expired", nil)
			return
		}
		var input struct {
			Comment string `json:"comment"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Comment details are invalid", nil)
			return
		}
		input.Comment = strings.TrimSpace(input.Comment)
		if input.Comment == "" || len(input.Comment) > 20000 {
			writeError(w, r, http.StatusBadRequest, "INVALID_COMMENT", "Comment is invalid", nil)
			return
		}
		now := time.Now().UTC()
		result := db.Model(&model.TicketComment{}).Where("id = ? AND ticket_id = ? AND user_id = ? AND created_at = ? AND updated_at = ?", comment.ID, ticket.ID, user.ID, comment.CreatedAt, comment.UpdatedAt).Updates(map[string]any{"comment": input.Comment, "edited_at": now})
		if result.Error != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update comment", nil)
			return
		}
		if result.RowsAffected != 1 {
			writeError(w, r, http.StatusConflict, "COMMENT_EDIT_EXPIRED", "The comment changed before it could be updated", nil)
			return
		}
		comment.Comment = input.Comment
		comment.EditedAt = &now
		writeSuccess(w, r, http.StatusOK, comment)
	}
}

func DeleteTicketComment(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || !user.IsAdmin() {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator access required", nil)
			return
		}
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		comment, ok := ticketCommentForRequest(w, r, db, ticket.ID)
		if !ok {
			return
		}
		if err := db.Delete(&comment).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete comment", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

func AssignTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportModeActive(db, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		var input struct {
			UserID *uint `json:"user_id"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || input.UserID == nil || *input.UserID == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "An agent user_id is required", nil)
			return
		}
		var assignee model.User
		if err := db.First(&assignee, *input.UserID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusBadRequest, "INVALID_ASSIGNEE", "The selected agent is unavailable", nil)
			return
		} else if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load the selected agent", nil)
			return
		}
		if !supportStaff(&assignee) || !assignee.IsActive {
			writeError(w, r, http.StatusBadRequest, "INVALID_ASSIGNEE", "The selected agent is unavailable", nil)
			return
		}
		if err := ticket.Assign(db, assignee.ID); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to assign ticket", nil)
			return
		}
		_ = model.CreateAuditLog(db, user.ID, "ticket.assigned", model.AuditEntityTicket, ticket.ID, ticket.Title, "Ticket assigned to support agent", "", model.AuditCategoryData)
		_ = model.CreateUserNotification(db, assignee.ID, model.NotificationTypeSupport, "Ticket assigned", "Ticket #"+strconv.FormatUint(uint64(ticket.ID), 10)+" was assigned to you.", model.NotificationSeverityInfo)
		_ = sendSupportTicketEmail(cfg, db, assignee.ID, "", "Ticket assigned to you", "A support ticket was assigned to you.", ticketEmailURL(ticket.ID), supportTicketEmailPreference)
		writeSuccess(w, r, http.StatusOK, ticket)
	}
}

func ResolveTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportModeActive(db, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		var input struct {
			Resolution string `json:"resolution"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Resolution details are invalid", nil)
			return
		}
		input.Resolution = strings.TrimSpace(input.Resolution)
		if input.Resolution == "" || len(input.Resolution) > 20000 {
			writeError(w, r, http.StatusBadRequest, "INVALID_RESOLUTION", "A valid resolution comment is required", nil)
			return
		}
		if err := ticket.Resolve(db, user.ID, input.Resolution); err != nil {
			if ticket.Status == model.StatusResolved || ticket.Status == model.StatusClosed || ticket.Status == model.StatusDraft {
				writeError(w, r, http.StatusConflict, "INVALID_TICKET_TRANSITION", "Ticket cannot be resolved in its current state", nil)
				return
			}
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to resolve ticket", nil)
			return
		}
		emailTicketUpdate(cfg, db, ticket, ticket.UserID, "Support ticket resolved", "Your support request was marked resolved.")
		writeSuccess(w, r, http.StatusOK, ticket)
	}
}

func CloseTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return ticketStatusAction(cfg, db, false, model.StatusClosed, func(ticket *model.Ticket) error { return ticket.Close(db) })
}

func ReopenTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return ticketStatusAction(cfg, db, true, model.StatusOpen, func(ticket *model.Ticket) error { return ticket.Reopen(db) })
}

func ticketStatusAction(cfg *config.Config, db *gorm.DB, allowOwner bool, next string, action func(*model.Ticket) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		if allowOwner {
			if user == nil || (!user.IsAdmin() && ticket.UserID != user.ID) {
				writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
				return
			}
		} else if !supportModeActive(db, user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		if (next == model.StatusOpen && ticket.Status != model.StatusResolved && ticket.Status != model.StatusClosed) || !ticket.CanTransition(next) {
			writeError(w, r, http.StatusConflict, "INVALID_TICKET_TRANSITION", "Ticket cannot change to the requested state", nil)
			return
		}
		if err := action(&ticket); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update ticket state", nil)
			return
		}
		if ticket.UserID != 0 {
			emailTicketUpdate(cfg, db, ticket, ticket.UserID, "Support ticket status changed", "Your support request status is now "+next+".")
		}
		writeSuccess(w, r, http.StatusOK, ticket)
	}
}

func ticketForRequest(w http.ResponseWriter, r *http.Request, db *gorm.DB, user *model.User) (model.Ticket, bool) {
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id == 0 {
		writeError(w, r, http.StatusBadRequest, "INVALID_TICKET_ID", "Ticket identifier is invalid", nil)
		return model.Ticket{}, false
	}
	var ticket model.Ticket
	if err := db.First(&ticket, id).Error; err != nil {
		writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
		return model.Ticket{}, false
	}
	if user == nil || (!supportModeActive(db, user) && ticket.UserID != user.ID) {
		writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
		return model.Ticket{}, false
	}
	return ticket, true
}

func ticketCommentForRequest(w http.ResponseWriter, r *http.Request, db *gorm.DB, ticketID uint) (model.TicketComment, bool) {
	id, err := strconv.ParseUint(chi.URLParam(r, "comment_id"), 10, 64)
	if err != nil || id == 0 {
		writeError(w, r, http.StatusBadRequest, "INVALID_COMMENT_ID", "Comment identifier is invalid", nil)
		return model.TicketComment{}, false
	}
	var comment model.TicketComment
	if err := db.Where("ticket_id = ?", ticketID).First(&comment, id).Error; err != nil {
		writeError(w, r, http.StatusNotFound, "COMMENT_NOT_FOUND", "Comment does not exist", nil)
		return model.TicketComment{}, false
	}
	return comment, true
}
