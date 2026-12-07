package handler

import (
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type SupportTicketRow struct {
	ID        uint
	Title     string
	Status    string
	Priority  string
	Category  string
	UpdatedAt string
}

type SupportCommentRow struct {
	Author    string
	Comment   string
	CreatedAt string
	Internal  bool
}

type supportTicketPageView struct {
	ApplicationName string
	APIVersion      string
	BaseURL         string
	MaxTicketChars  int
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	CSRF            string
	Tickets         []SupportTicketRow
	SupportStaff    bool
	SupportMode     bool
	IsDraft         bool
	Error           string
	Notice          string
	Page            int
	Pages           int
	PreviousURL     string
	NextURL         string
	Ticket          model.Ticket
	Comments        []SupportCommentRow
	Attachments     []model.TicketAttachment
	CanReopen       bool
}

// SupportTicketsPage serves the signed-in user's support ticket list and form.
func SupportTicketsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "support_tickets.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if parseErr != nil {
			http.Error(w, "Support page unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		maxTicketChars := 10000
		if cfg.Support.MaxTicketChars > 0 {
			maxTicketChars = cfg.Support.MaxTicketChars
		}
		language := accountLanguage(cfg, r)
		baseURL := resolvedBaseURL(r, cfg)
		view := supportTicketPageView{ApplicationName: cfg.Application.Name, APIVersion: cfg.Server.APIVersion, BaseURL: baseURL, MaxTicketChars: maxTicketChars, Language: language, Dir: languageDirection(language), Theme: accountTheme(r, user), CSRF: middleware.CSRFTokenFromContext(r)}
		view.NextTheme = nextPublicTheme(view.Theme)
		view.SupportStaff = supportStaff(user)
		if view.SupportStaff {
			if user.IsAdmin() {
				view.SupportMode = true
			} else {
				var profile model.SupportAgentProfile
				if db.Where("user_id = ?", user.ID).First(&profile).Error == nil {
					view.SupportMode = profile.SupportMode
				}
			}
		}
		if r.Method == http.MethodPost {
			if view.SupportMode {
				http.Error(w, "Ticket creation is unavailable in support mode", http.StatusForbidden)
				return
			}
			if !cfg.Support.Enabled {
				view.Error = "Support is currently unavailable."
			} else if cfg.Support.RateLimit.UserTicketCreate > 0 && supportRateLimited(cfg, r, "support-ticket-create", cfg.Support.RateLimit.UserTicketCreate, time.Hour) {
				view.Error = "Too many support requests. Please try again later."
			} else {
				r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
				if err := r.ParseForm(); err != nil {
					view.Error = "The ticket form is too large or invalid."
				} else {
					ticket, code := createTicketRecord(cfg, db, user, ticketCreateInput{Title: r.FormValue("title"), Description: r.FormValue("description"), Priority: r.FormValue("priority"), Category: r.FormValue("category")})
					if code == "SERVER_ERROR" {
						view.Error = "Unable to create your support request. Please try again."
					} else if code != "" {
						view.Error = "Enter a title, description, priority, and category that meet the limits."
					} else {
						http.Redirect(w, r, baseURL+"/support/tickets/"+strconv.FormatUint(uint64(ticket.ID), 10), http.StatusSeeOther)
						return
					}
				}
			}
		}
		pageNumber, perPage, valid := ticketPagination(r)
		if !valid || pageNumber > int(^uint(0)>>1)/perPage {
			http.Error(w, "Ticket page is invalid", http.StatusBadRequest)
			return
		}
		query := db.Model(&model.Ticket{})
		supportMode := false
		if supportStaff(user) {
			if user.IsAdmin() {
				supportMode = true
			} else {
				var profile model.SupportAgentProfile
				if db.Where("user_id = ?", user.ID).First(&profile).Error == nil {
					supportMode = profile.SupportMode
				}
			}
		}
		view.SupportMode = supportMode
		if supportMode {
			query = query.Where("status <> ?", model.StatusDraft)
		} else {
			query = query.Where("user_id = ?", user.ID)
		}
		var total int64
		if err := query.Count(&total).Error; err != nil {
			http.Error(w, "Support tickets are unavailable", http.StatusInternalServerError)
			return
		}
		view.Page = pageNumber
		view.Pages = int((total + int64(perPage) - 1) / int64(perPage))
		if view.Pages < 1 {
			view.Pages = 1
		}
		if view.Page > 1 {
			view.PreviousURL = baseURL + "/support/tickets?page=" + strconv.Itoa(view.Page-1) + "&per_page=" + strconv.Itoa(perPage)
		}
		if view.Page < view.Pages {
			view.NextURL = baseURL + "/support/tickets?page=" + strconv.Itoa(view.Page+1) + "&per_page=" + strconv.Itoa(perPage)
		}
		var tickets []model.Ticket
		if err := query.Order("updated_at DESC, id DESC").Limit(perPage).Offset((pageNumber - 1) * perPage).Find(&tickets).Error; err != nil {
			http.Error(w, "Support tickets are unavailable", http.StatusInternalServerError)
			return
		}
		view.Tickets = make([]SupportTicketRow, 0, len(tickets))
		userTimezone := ""
		if user := middleware.GetUserFromContext(r.Context()); user != nil {
			userTimezone = user.Timezone
		}
		timezone := displayTimezone(cfg, userTimezone)
		for _, ticket := range tickets {
			view.Tickets = append(view.Tickets, SupportTicketRow{ID: ticket.ID, Title: ticket.Title, Status: ticket.Status, Priority: ticket.Priority, Category: ticket.Category, UpdatedAt: formatTimeForRequest(r, ticket.UpdatedAt, accountLanguage(cfg, r), timezone, middleware.IsTorRequest(r), cfg.Server.Timezone)})
		}
		writeSupportTicketPage(w, r, cfg, page, view)
	}
}

// SupportTicketPage serves a ticket conversation and its lifecycle forms.
func SupportTicketPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "support_ticket.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if parseErr != nil {
			http.Error(w, "Support ticket unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			http.NotFound(w, r)
			return
		}
		var ticket model.Ticket
		if err := db.First(&ticket, id).Error; err != nil || (ticket.Status == model.StatusDraft && ticket.UserID != user.ID) || (!supportStaff(user) && ticket.UserID != user.ID) {
			http.NotFound(w, r)
			return
		}
		mode := false
		if supportStaff(user) {
			if user.IsAdmin() {
				mode = true
			} else {
				var profile model.SupportAgentProfile
				if db.Where("user_id = ?", user.ID).First(&profile).Error == nil {
					mode = profile.SupportMode
				}
			}
		}
		if !mode && ticket.UserID != user.ID {
			http.NotFound(w, r)
			return
		}
		maxTicketChars := 10000
		if cfg != nil && cfg.Support.MaxTicketChars > 0 {
			maxTicketChars = cfg.Support.MaxTicketChars
		}
		language := accountLanguage(cfg, r)
		baseURL := resolvedBaseURL(r, cfg)
		view := supportTicketPageView{ApplicationName: cfg.Application.Name, APIVersion: cfg.Server.APIVersion, BaseURL: baseURL, MaxTicketChars: maxTicketChars, Language: language, Dir: languageDirection(language), Theme: accountTheme(r, user), CSRF: middleware.CSRFTokenFromContext(r), Ticket: ticket, SupportStaff: mode, SupportMode: mode, IsDraft: ticket.Status == model.StatusDraft, CanReopen: ticket.Status == model.StatusResolved || ticket.Status == model.StatusClosed}
		view.NextTheme = nextPublicTheme(view.Theme)
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
			if err := r.ParseForm(); err != nil {
				view.Error = "The submitted form is too large or invalid."
			} else if err := applySupportTicketPageAction(cfg, db, user, &ticket, action, r); err != nil {
				view.Error = supportPageErrorMessage(err)
				var booleanErr booleanRequestError
				if errors.As(err, &booleanErr) {
					w.WriteHeader(http.StatusBadRequest)
				}
			} else {
				internal, _ := config.ParseBool(r.FormValue("internal"), false)
				if action == "comment" && !internal {
					if view.SupportMode && ticket.UserID != user.ID {
						emailTicketUpdate(cfg, db, ticket, ticket.UserID, "Support replied to your ticket", "A support agent replied to your request.")
					} else if ticket.AssignedTo != nil {
						emailTicketUpdate(cfg, db, ticket, *ticket.AssignedTo, "Customer replied to a support ticket", "A customer replied to an assigned ticket.")
					}
				} else if action == "resolve" {
					emailTicketUpdate(cfg, db, ticket, ticket.UserID, "Support ticket resolved", "Your support request was marked resolved.")
				}
				http.Redirect(w, r, baseURL+"/support/tickets/"+strconv.FormatUint(id, 10)+"?notice=updated", http.StatusSeeOther)
				return
			}
		}
		view.Ticket = ticket
		if err := db.Where("ticket_id = ?", ticket.ID).Order("id ASC").Find(&view.Attachments).Error; err != nil {
			http.Error(w, "Support attachments are unavailable", http.StatusInternalServerError)
			return
		}
		comments, err := ticket.GetComments(db, view.SupportMode)
		if err != nil {
			http.Error(w, "Support conversation is unavailable", http.StatusInternalServerError)
			return
		}
		view.Comments = make([]SupportCommentRow, 0, len(comments))
		for _, comment := range comments {
			var author model.User
			if err := db.Select("username").First(&author, comment.UserID).Error; err != nil {
				http.Error(w, "Support conversation is unavailable", http.StatusInternalServerError)
				return
			}
			userTimezone := ""
			if user := middleware.GetUserFromContext(r.Context()); user != nil {
				userTimezone = user.Timezone
			}
			view.Comments = append(view.Comments, SupportCommentRow{Author: author.Username, Comment: comment.Comment, CreatedAt: formatTimeForRequest(r, comment.CreatedAt, language, displayTimezone(cfg, userTimezone), middleware.IsTorRequest(r), cfg.Server.Timezone), Internal: comment.IsInternal})
		}
		if r.URL.Query().Get("notice") == "updated" {
			view.Notice = i18n.Translate(language, "support.messages.updated")
		}
		view.Error = translateSupportTicketPageError(language, view.Error)
		writeSupportTicketPage(w, r, cfg, page, view)
	}
}

func translateSupportTicketPageError(language, message string) string {
	keys := map[string]string{
		"Support is currently unavailable.":                                        "support.messages.unavailable",
		"Too many support requests. Please try again later.":                       "support.messages.rate_limited",
		"The ticket form is too large or invalid.":                                 "support.messages.invalid_form",
		"Unable to create your support request. Please try again.":                 "support.messages.create_failed",
		"Enter a title, description, priority, and category that meet the limits.": "support.messages.create_invalid",
		"The submitted form is too large or invalid.":                              "support.messages.submitted_invalid",
		"Enter a reply within the 20,000-character limit.":                         "support.messages.reply_invalid",
		"This ticket action is unavailable.":                                       "support.messages.action_unavailable",
		"Closed tickets are read-only. Reopen the ticket before replying.":         "support.messages.closed_read_only",
		"This ticket cannot be reopened in its current state.":                     "support.messages.reopen_invalid",
		"Enter a resolution within the 20,000-character limit.":                    "support.messages.resolution_invalid",
		"Unable to update the ticket. Please try again.":                           "support.messages.update_failed",
	}
	if key, ok := keys[message]; ok {
		return i18n.Translate(language, key)
	}
	return message
}

func supportPageErrorMessage(err error) string {
	switch err.Error() {
	case "enter a reply within the 20,000-character limit":
		return "Enter a reply within the 20,000-character limit."
	case "this ticket action is unavailable":
		return "This ticket action is unavailable."
	case "closed tickets are read-only; reopen the ticket before replying":
		return "Closed tickets are read-only. Reopen the ticket before replying."
	case "this ticket cannot be reopened in its current state":
		return "This ticket cannot be reopened in its current state."
	case "enter a resolution within the 20,000-character limit":
		return "Enter a resolution within the 20,000-character limit."
	default:
		return "Unable to update the ticket. Please try again."
	}
}

func applySupportTicketPageAction(cfg *config.Config, db *gorm.DB, user *model.User, ticket *model.Ticket, action string, r *http.Request) error {
	switch action {
	case "comment":
		draft, err := parseFormBool(r, "draft", false)
		if err != nil {
			return err
		}
		if ticket.Status == model.StatusDraft && draft {
			if ticket.UserID != user.ID {
				return errors.New("this ticket action is unavailable")
			}
			title, description := strings.TrimSpace(r.FormValue("title")), strings.TrimSpace(r.FormValue("description"))
			maxChars := 10000
			if cfg != nil && cfg.Support.MaxTicketChars > 0 {
				maxChars = cfg.Support.MaxTicketChars
			}
			if title == "" || len(title) > 200 || description == "" || len(description) > maxChars || !validTicketCategory(r.FormValue("category")) {
				return errors.New("enter a valid title, description, and category for this draft")
			}
			ticket.Title, ticket.Description, ticket.Category, ticket.Priority = title, description, r.FormValue("category"), r.FormValue("priority")
			if ticket.Priority != model.PriorityLow && ticket.Priority != model.PriorityMedium && ticket.Priority != model.PriorityHigh && ticket.Priority != model.PriorityCritical {
				return errors.New("this ticket action is unavailable")
			}
			if err := db.Save(ticket).Error; err != nil {
				return err
			}
			submit, err := parseFormBool(r, "submit", false)
			if err != nil {
				return err
			}
			if submit {
				if err := ticket.UpdateStatus(db, model.StatusOpen); err != nil {
					return err
				}
				_ = model.CreateAuditLog(db, user.ID, "ticket.created", model.AuditEntityTicket, ticket.ID, ticket.Title, "Ticket draft submitted", "", model.AuditCategoryData)
				notifySupportTicketAgents(db, ticket.ID)
			}
			return nil
		}
		comment := strings.TrimSpace(r.FormValue("comment"))
		if comment == "" || len(comment) > 20000 {
			return errors.New("enter a reply within the 20,000-character limit")
		}
		internal, err := parseFormBool(r, "internal", false)
		if err != nil {
			return err
		}
		if internal && !supportModeActive(db, user) {
			return errors.New("this ticket action is unavailable")
		}
		_, err = ticket.AddComment(db, user.ID, comment, internal)
		if err != nil && ticket.Status == model.StatusClosed {
			return errors.New("closed tickets are read-only; reopen the ticket before replying")
		}
		return err
	case "reopen":
		if !user.IsAdmin() && ticket.UserID != user.ID {
			return errors.New("this ticket action is unavailable")
		}
		if (ticket.Status != model.StatusResolved && ticket.Status != model.StatusClosed) || !ticket.CanTransition(model.StatusOpen) {
			return errors.New("this ticket cannot be reopened in its current state")
		}
		return ticket.Reopen(db)
	case "resolve":
		if !supportModeActive(db, user) {
			return errors.New("this ticket action is unavailable")
		}
		resolution := strings.TrimSpace(r.FormValue("resolution"))
		if resolution == "" || len(resolution) > 20000 {
			return errors.New("enter a resolution within the 20,000-character limit")
		}
		return ticket.Resolve(db, user.ID, resolution)
	default:
		return errors.New("this ticket action is unavailable")
	}
}

func writeSupportTicketPage(w http.ResponseWriter, r *http.Request, cfg *config.Config, page *template.Template, view supportTicketPageView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	title := "Support tickets"
	if view.Ticket.ID != 0 {
		title = view.Ticket.Title
	}
	data := publicShellTemplateData(view, cfg, r, title, "Manage support requests and conversations.")
	data["Mode"] = "support"
	if err := executePageTemplate(w, page, data); err != nil {
		http.Error(w, "Support page unavailable", http.StatusInternalServerError)
	}
}
