package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func ListTickets(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		query := db.Model(&model.Ticket{})
		if supportModeActive(db, user) {
			query = query.Where("status <> ?", model.StatusDraft)
		} else {
			query = query.Where("user_id = ?", user.ID)
		}
		page, perPage, valid := ticketPagination(r)
		if !valid {
			writeError(w, r, http.StatusBadRequest, "INVALID_PAGINATION", "Page must be positive and per_page must be between 1 and 100", nil)
			return
		}
		var total int64
		if err := query.Count(&total).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list tickets", nil)
			return
		}
		tickets := make([]model.Ticket, 0)
		if page <= int(^uint(0)>>1)/perPage {
			if err := query.Order("created_at DESC, id DESC").Limit(perPage).Offset((page - 1) * perPage).Find(&tickets).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list tickets", nil)
				return
			}
		}
		setTicketPaginationLinks(w, r, page, perPage, total)
		writeJSON(w, r, http.StatusOK, apiResponse{
			OK:   true,
			Data: tickets,
			Pagination: map[string]int64{
				"page": int64(page), "per_page": int64(perPage), "total": total,
			},
		})
	}
}

func ticketPagination(r *http.Request) (int, int, bool) {
	page := 1
	perPage := 20
	if value := r.URL.Query().Get("page"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			return 0, 0, false
		}
		page = parsed
	}
	if value := r.URL.Query().Get("per_page"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100 {
			return 0, 0, false
		}
		perPage = parsed
	}
	return page, perPage, true
}

func setTicketPaginationLinks(w http.ResponseWriter, r *http.Request, page, perPage int, total int64) {
	totalPages := int((total + int64(perPage) - 1) / int64(perPage))
	if totalPages < 1 {
		totalPages = 1
	}
	add := func(number int, relation string) string {
		values := url.Values{}
		values.Set("page", strconv.Itoa(number))
		values.Set("per_page", strconv.Itoa(perPage))
		return fmt.Sprintf("<%s?%s>; rel=\"%s\"", r.URL.Path, values.Encode(), relation)
	}
	links := []string{add(1, "first"), add(totalPages, "last")}
	if page > 1 {
		links = append(links, add(page-1, "prev"))
	}
	if page < totalPages {
		links = append(links, add(page+1, "next"))
	}
	w.Header().Set("Link", strings.Join(links, ", "))
}

func CreateTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if supportModeActive(db, user) {
			writeError(w, r, http.StatusForbidden, "SUPPORT_MODE_ACTIVE", "Exit support mode before creating a personal ticket", nil)
			return
		}
		if cfg != nil && !cfg.Support.Enabled {
			writeError(w, r, http.StatusServiceUnavailable, "SUPPORT_DISABLED", "Support is disabled", nil)
			return
		}
		if cfg != nil && !supportStaff(user) && cfg.Support.RateLimit.UserTicketCreate > 0 && supportRateLimited(cfg, r, "support-ticket-create", cfg.Support.RateLimit.UserTicketCreate, time.Hour) {
			supportRateError(w, r)
			return
		}
		var request ticketCreateInput
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Ticket details are invalid", nil)
			return
		}
		ticket, code := createTicketRecord(cfg, db, user, request)
		if code != "" {
			switch code {
			case "INVALID_TICKET":
				writeError(w, r, http.StatusBadRequest, code, "Ticket title or description is invalid", nil)
			case "INVALID_PRIORITY":
				writeError(w, r, http.StatusBadRequest, code, "Ticket priority is invalid", nil)
			case "INVALID_CATEGORY":
				writeError(w, r, http.StatusBadRequest, code, "Ticket category is invalid", nil)
			default:
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create ticket", nil)
			}
			return
		}
		writeSuccess(w, r, http.StatusCreated, ticket)
	}
}

type ticketCreateInput struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Priority    string `json:"priority"`
	Category    string `json:"category"`
}

func createTicketRecord(cfg *config.Config, db *gorm.DB, user *model.User, input ticketCreateInput) (model.Ticket, string) {
	input.Title = strings.TrimSpace(input.Title)
	input.Description = strings.TrimSpace(input.Description)
	maxChars := 10000
	if cfg != nil && cfg.Support.MaxTicketChars > 0 {
		maxChars = cfg.Support.MaxTicketChars
	}
	if input.Title == "" || len(input.Title) > 200 || input.Description == "" || len(input.Description) > maxChars {
		return model.Ticket{}, "INVALID_TICKET"
	}
	if input.Priority == "" {
		input.Priority = model.PriorityMedium
	}
	if input.Priority != model.PriorityLow && input.Priority != model.PriorityMedium && input.Priority != model.PriorityHigh && input.Priority != model.PriorityCritical {
		return model.Ticket{}, "INVALID_PRIORITY"
	}
	if input.Category == "" {
		input.Category = model.TicketCategoryGeneral
	}
	if !validTicketCategory(input.Category) {
		return model.Ticket{}, "INVALID_CATEGORY"
	}
	ticket := model.Ticket{UserID: user.ID, Title: input.Title, Description: input.Description, Priority: input.Priority, Category: input.Category, Status: model.StatusOpen}
	if err := db.Create(&ticket).Error; err != nil {
		return model.Ticket{}, "SERVER_ERROR"
	}
	_ = model.CreateAuditLog(db, user.ID, "ticket.created", model.AuditEntityTicket, ticket.ID, ticket.Title, "Support ticket created", "", model.AuditCategoryData)
	var agents []model.User
	if db.Where("role IN ? AND is_active = ?", []string{model.RoleSupport, model.RoleAdmin}, true).Find(&agents).Error == nil {
		for _, agent := range agents {
			_ = model.CreateUserNotification(db, agent.ID, model.NotificationTypeSupport, "New support ticket", "Ticket #"+strconv.FormatUint(uint64(ticket.ID), 10)+" is waiting for a response.", model.NotificationSeverityInfo)
		}
	}
	_ = sendSupportTicketEmail(cfg, db, user.ID, "", "Support request received", "Your support request was received.", ticketEmailURL(ticket.ID), supportTicketEmailPreference)
	return ticket, ""
}

func GetTicket(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_TICKET_ID", "Ticket identifier is invalid", nil)
			return
		}
		var ticket model.Ticket
		if err := db.First(&ticket, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
			return
		}
		if user == nil || (!supportModeActive(db, user) && ticket.UserID != user.ID) {
			writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
			return
		}
		comments, err := ticket.GetComments(db, supportModeActive(db, user))
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read ticket comments", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"ticket": ticket, "comments": comments})
	}
}

func AddTicketComment(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_TICKET_ID", "Ticket identifier is invalid", nil)
			return
		}
		var ticket model.Ticket
		if err := db.First(&ticket, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
			return
		}
		if user == nil || (!supportModeActive(db, user) && ticket.UserID != user.ID) {
			writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
			return
		}
		if ticket.Status == model.StatusClosed {
			writeError(w, r, http.StatusConflict, "TICKET_READ_ONLY", "Closed tickets are read-only", nil)
			return
		}
		var request struct {
			Comment    string      `json:"comment"`
			IsInternal config.Bool `json:"is_internal"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Comment details are invalid", nil)
			return
		}
		request.Comment = strings.TrimSpace(request.Comment)
		if request.Comment == "" || len(request.Comment) > 20000 || (bool(request.IsInternal) && !supportModeActive(db, user)) {
			writeError(w, r, http.StatusBadRequest, "INVALID_COMMENT", "Comment is invalid", nil)
			return
		}
		comment, err := ticket.AddComment(db, user.ID, request.Comment, bool(request.IsInternal))
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to add ticket comment", nil)
			return
		}
		if !bool(request.IsInternal) {
			if supportModeActive(db, user) {
				if ticket.UserID != user.ID {
					emailTicketUpdate(cfg, db, ticket, ticket.UserID, "Support replied to your ticket", "A support agent replied to your request.")
				}
			} else if ticket.AssignedTo != nil {
				emailTicketUpdate(cfg, db, ticket, *ticket.AssignedTo, "Customer replied to a support ticket", "A customer replied to an assigned ticket.")
			}
		}
		writeSuccess(w, r, http.StatusCreated, comment)
	}
}

func supportStaff(user *model.User) bool {
	return user != nil && (user.IsAdmin() || user.IsSupport())
}

func validTicketCategory(category string) bool {
	switch category {
	case model.TicketCategoryTechnical, model.TicketCategoryFeature, model.TicketCategoryAccount, model.TicketCategoryBilling, model.TicketCategorySecurity, model.TicketCategoryGeneral, model.TicketCategoryVerify, model.TicketCategoryAbuse:
		return true
	default:
		return false
	}
}
