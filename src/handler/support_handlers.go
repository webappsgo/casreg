package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

var supportSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,159}$`)

func supportModeActive(db *gorm.DB, user *model.User) bool {
	if user == nil {
		return false
	}
	if user.IsAdmin() {
		return true
	}
	if !user.IsSupport() {
		return false
	}
	var profile model.SupportAgentProfile
	if db.Where("user_id = ?", user.ID).Select("support_mode").First(&profile).Error != nil || !profile.SupportMode {
		return false
	}
	return true
}

// SupportArticles serves filtered, relevance-ranked public and internal articles.
func SupportArticles(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil && cfg != nil && cfg.Support.RateLimit.GuestKBSearch > 0 && supportRateLimited(cfg, r, "support-kb", cfg.Support.RateLimit.GuestKBSearch, time.Minute) {
			supportRateError(w, r)
			return
		}
		internal := supportStaff(user)
		state := strings.TrimSpace(r.URL.Query().Get("state"))
		query := db.Model(&model.SupportArticle{})
		if !internal {
			query = query.Where("visibility = ? AND state = ?", model.VisibilityPublic, "published")
		} else if state == "draft" || state == "review" || state == "archived" {
			query = query.Where("state = ?", state)
			if !user.IsAdmin() {
				query = query.Where("author_id = ?", user.ID)
			}
		} else {
			query = query.Where("state = ?", "published")
		}
		if category := strings.TrimSpace(r.URL.Query().Get("category")); category != "" {
			query = query.Where("category = ?", category)
		}
		var rows []model.SupportArticle
		if err := query.Order("updated_at DESC, id DESC").Limit(200).Find(&rows).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list support articles", nil)
			return
		}
		term := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		if term != "" {
			scored := make([]scoredArticle, 0, len(rows))
			for _, article := range rows {
				if score := articleSearchScore(article, term); score > 0 {
					scored = append(scored, scoredArticle{article: article, score: score})
				}
			}
			sort.SliceStable(scored, func(i, j int) bool { return scored[i].score > scored[j].score })
			rows = rows[:0]
			for _, item := range scored {
				rows = append(rows, item.article)
			}
		}
		writeSuccess(w, r, http.StatusOK, rows)
	}
}

type scoredArticle struct {
	article model.SupportArticle
	score   int
}

func articleSearchScore(article model.SupportArticle, term string) int {
	score := 0
	if strings.Contains(strings.ToLower(article.Title), term) {
		score += 100
	}
	for _, tag := range article.Tags {
		if strings.Contains(strings.ToLower(tag), term) {
			score += 50
		}
	}
	if strings.Contains(strings.ToLower(article.Category), term) {
		score += 25
	}
	if strings.Contains(strings.ToLower(article.Body), term) {
		score += 10
	}
	return score
}

// SupportArticleByID returns an article by its stable slug without changing it.
func SupportArticleByID(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		id := chi.URLParam(r, "id")
		var article model.SupportArticle
		query := db.Where("slug = ? OR CAST(id AS TEXT) = ?", id, id)
		if !supportStaff(user) {
			query = query.Where("visibility = ? AND state = ?", model.VisibilityPublic, "published")
		}
		if err := query.First(&article).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "ARTICLE_NOT_FOUND", "Article does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"article": article, "rendered_html": renderSupportMarkdown(article.Body)})
	}
}

// SaveSupportArticle creates or updates an article for a support agent.
func SaveSupportArticle(db *gorm.DB, update bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportStaff(user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		var input model.SupportArticle
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Article details are invalid", nil)
			return
		}
		input.Title = strings.TrimSpace(input.Title)
		input.Slug = strings.TrimSpace(strings.ToLower(input.Slug))
		input.Body = strings.TrimSpace(input.Body)
		if input.Slug == "" {
			input.Slug = strings.ToLower(strings.ReplaceAll(input.Title, " ", "-"))
		}
		if !supportSlugPattern.MatchString(input.Slug) || input.Title == "" || len(input.Title) > 200 || input.Body == "" || len(input.Body) > 100000 || (input.Visibility != model.VisibilityPublic && input.Visibility != model.VisibilityInternal) {
			writeError(w, r, http.StatusBadRequest, "INVALID_ARTICLE", "Article title, slug, visibility, or body is invalid", nil)
			return
		}
		if input.State == "" {
			input.State = "draft"
		}
		if input.State != "draft" && input.State != "review" && input.State != "published" && input.State != "archived" {
			writeError(w, r, http.StatusBadRequest, "INVALID_ARTICLE_STATE", "Article state is invalid", nil)
			return
		}
		if input.State == "published" && !user.IsAdmin() {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only administrators can publish articles", nil)
			return
		}
		if input.Category == "" {
			input.Category = "General"
		}
		input.AuthorID = user.ID
		if input.State == "published" {
			now := time.Now().UTC()
			input.PublishedAt = &now
		}
		if update {
			var existing model.SupportArticle
			if err := db.First(&existing, chi.URLParam(r, "id")).Error; err != nil {
				writeError(w, r, http.StatusNotFound, "ARTICLE_NOT_FOUND", "Article does not exist", nil)
				return
			}
			if !user.IsAdmin() && existing.AuthorID != user.ID {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Article author access required", nil)
				return
			}
			input.ID, input.CreatedAt, input.ViewCount, input.Helpful, input.NotHelpful = existing.ID, existing.CreatedAt, existing.ViewCount, existing.Helpful, existing.NotHelpful
			if err := db.Save(&input).Error; err != nil {
				writeError(w, r, http.StatusConflict, "ARTICLE_CONFLICT", "Unable to save article", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, input)
			return
		}
		if err := db.Create(&input).Error; err != nil {
			writeError(w, r, http.StatusConflict, "ARTICLE_CONFLICT", "Unable to create article", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, input)
	}
}

// ArchiveSupportArticle retires a knowledge base article without deleting history.
func ArchiveSupportArticle(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || !user.IsAdmin() {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator access required", nil)
			return
		}
		if err := db.Model(&model.SupportArticle{}).Where("id = ?", chi.URLParam(r, "id")).Update("state", "archived").Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to archive article", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"archived": true})
	}
}

// SupportChatStatus reports whether an available agent can receive a chat.
func SupportChatStatus(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg != nil && !cfg.Support.ChatEnabled {
			writeSuccess(w, r, http.StatusOK, map[string]any{"available": false, "reason": "disabled"})
			return
		}
		var agents int64
		var chats int64
		db.Model(&model.SupportAgentProfile{}).Where("availability = ?", "available").Count(&agents)
		db.Model(&model.SupportChatSession{}).Where("status = ?", "open").Count(&chats)
		limit := 20
		if cfg != nil && cfg.Support.MaxConcurrentChats > 0 {
			limit = cfg.Support.MaxConcurrentChats
		}
		withinHours := cfg == nil || supportWithinBusinessHours(cfg.Support.BusinessHours, time.Now())
		writeSuccess(w, r, http.StatusOK, map[string]any{"available": agents > 0 && chats < int64(limit) && withinHours, "available_agents": agents, "active_chats": chats, "business_hours": withinHours})
	}
}

// StartSupportChat creates a session and assigns the least busy available agent.
func StartSupportChat(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if cfg != nil && !cfg.Support.ChatEnabled {
			writeError(w, r, http.StatusServiceUnavailable, "CHAT_UNAVAILABLE", "Live chat is disabled", nil)
			return
		}
		timeout := 15
		if cfg != nil && cfg.Support.ChatTimeoutMin > 0 {
			timeout = cfg.Support.ChatTimeoutMin
		}
		_ = model.ProcessSupportChatTimeouts(db, time.Now().UTC(), timeout)
		if supportModeActive(db, user) {
			writeError(w, r, http.StatusForbidden, "SUPPORT_MODE_ACTIVE", "Exit support mode before starting a user chat", nil)
			return
		}
		var profiles []model.SupportAgentProfile
		if err := db.Where("availability = ?", "available").Order("last_activity ASC").Find(&profiles).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to find an available agent", nil)
			return
		}
		if len(profiles) == 0 {
			writeError(w, r, http.StatusServiceUnavailable, "CHAT_UNAVAILABLE", "No agents are currently available", nil)
			return
		}
		var active int64
		db.Model(&model.SupportChatSession{}).Where("status = ?", "open").Count(&active)
		limit := 20
		if cfg != nil && cfg.Support.MaxConcurrentChats > 0 {
			limit = cfg.Support.MaxConcurrentChats
		}
		if active >= int64(limit) {
			writeError(w, r, http.StatusServiceUnavailable, "CHAT_CAPACITY", "Chat capacity has been reached", nil)
			return
		}
		if cfg != nil && !supportWithinBusinessHours(cfg.Support.BusinessHours, time.Now()) {
			writeError(w, r, http.StatusServiceUnavailable, "CHAT_OUTSIDE_BUSINESS_HOURS", "Live chat is outside business hours", nil)
			return
		}
		var input struct {
			Topic string `json:"topic"`
		}
		if r.ContentLength > 0 && decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Chat details are invalid", nil)
			return
		}
		agentID := profiles[0].UserID
		now := time.Now().UTC()
		session := model.SupportChatSession{UserID: user.ID, AgentID: &agentID, Topic: strings.TrimSpace(input.Topic), Status: "open", LastMessageAt: now}
		if err := db.Create(&session).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to start chat", nil)
			return
		}
		_ = model.CreateUserNotification(db, agentID, model.NotificationTypeSupport, "New support chat", "A user is waiting in live chat.", model.NotificationSeverityInfo)
		writeSuccess(w, r, http.StatusCreated, session)
	}
}

func supportChatSession(db *gorm.DB, r *http.Request, user *model.User) (model.SupportChatSession, error) {
	var session model.SupportChatSession
	err := db.First(&session, chi.URLParam(r, "id")).Error
	if err != nil {
		return session, err
	}
	if user == nil {
		return session, gorm.ErrRecordNotFound
	}
	if supportModeActive(db, user) {
		if session.AgentID == nil || (!user.IsAdmin() && *session.AgentID != user.ID) {
			return session, gorm.ErrRecordNotFound
		}
	} else if session.UserID != user.ID {
		return session, gorm.ErrRecordNotFound
	}
	return session, nil
}

// SupportChatSessionHandler provides transcript polling and message submission.
func SupportChatSessionHandler(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		session, err := supportChatSession(db, r, user)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "CHAT_NOT_FOUND", "Chat session does not exist", nil)
			return
		}
		if r.Method == http.MethodGet {
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				serveSupportWebSocket(cfg, db, w, r, session, user)
				return
			}
			var messages []model.SupportChatMessage
			if err := db.Where("session_id = ?", session.ID).Order("id ASC").Limit(500).Find(&messages).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load chat", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"session": session, "messages": messages})
			return
		}
		var input struct {
			Message string `json:"message"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Message is invalid", nil)
			return
		}
		input.Message = strings.TrimSpace(input.Message)
		if cfg != nil && cfg.Support.RateLimit.UserChatMessages > 0 && supportRateLimited(cfg, r, "support-chat-messages", cfg.Support.RateLimit.UserChatMessages, time.Minute) {
			supportRateError(w, r)
			return
		}
		if input.Message == "" || len(input.Message) > 20000 {
			writeError(w, r, http.StatusBadRequest, "INVALID_MESSAGE", "Message must contain 1 to 20,000 characters", nil)
			return
		}
		if session.Status != "open" {
			writeError(w, r, http.StatusConflict, "CHAT_CLOSED", "Chat session is closed", nil)
			return
		}
		message := model.SupportChatMessage{SessionID: session.ID, UserID: user.ID, Body: input.Message}
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&message).Error; err != nil {
				return err
			}
			return tx.Model(&session).Update("last_message_at", time.Now().UTC()).Error
		})
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to send message", nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, message)
	}
}

// EndSupportChat closes a chat session for either participant.
func EndSupportChat(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		session, err := supportChatSession(db, r, user)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "CHAT_NOT_FOUND", "Chat session does not exist", nil)
			return
		}
		now := time.Now().UTC()
		if err := db.Model(&session).Updates(map[string]any{"status": "ended", "ended_at": now}).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to end chat", nil)
			return
		}
		var messages []model.SupportChatMessage
		if err := db.Where("session_id = ?", session.ID).Order("id ASC").Limit(500).Find(&messages).Error; err == nil {
			var transcript strings.Builder
			for _, message := range messages {
				if transcript.Len() < 90000 {
					transcript.WriteString("User ")
					transcript.WriteString(strconv.FormatUint(uint64(message.UserID), 10))
					transcript.WriteString(": ")
					transcript.WriteString(message.Body)
					transcript.WriteString("\n")
				}
			}
			_ = sendSupportTicketEmail(cfg, db, session.UserID, "", "Your support chat transcript", "Your support chat has ended. Transcript:\n"+transcript.String(), "", supportChatEmailPreference)
		}
		if session.AgentID != nil {
			_ = model.CreateUserNotification(db, *session.AgentID, model.NotificationTypeSupport, "Support chat ended", "A live chat session has ended.", model.NotificationSeverityInfo)
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"ended": true})
	}
}

// TransferSupportChat hands a chat to another available support agent.
func TransferSupportChat(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportStaff(user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		session, err := supportChatSession(db, r, user)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "CHAT_NOT_FOUND", "Chat session does not exist", nil)
			return
		}
		var input struct {
			AgentID uint `json:"agent_id"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || input.AgentID == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A destination agent is required", nil)
			return
		}
		var target model.SupportAgentProfile
		if err := db.Where("user_id = ? AND availability = ?", input.AgentID, "available").First(&target).Error; err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_AGENT", "Destination agent is unavailable", nil)
			return
		}
		session.AgentID = &target.UserID
		if err := db.Save(&session).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to transfer chat", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, session)
	}
}

// SupportAgentAPI lists agents, changes own status, or returns support metrics.
func SupportAgentAPI(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportStaff(user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		switch action {
		case "mode":
			var input struct {
				Enabled config.Bool `json:"enabled"`
			}
			if decodeIdentityRequest(w, r, &input) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Support mode is invalid", nil)
				return
			}
			profile := model.SupportAgentProfile{UserID: user.ID, Availability: "offline", LastActivity: time.Now().UTC()}
			enabled := bool(input.Enabled)
			if err := db.Where("user_id = ?", user.ID).Assign(map[string]any{"support_mode": enabled}).FirstOrCreate(&profile).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update support mode", nil)
				return
			}
			if err := db.Model(&profile).Update("support_mode", enabled).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update support mode", nil)
				return
			}
			profile.SupportMode = enabled
			writeSuccess(w, r, http.StatusOK, map[string]bool{"support_mode": profile.SupportMode})
		case "status":
			var input struct {
				Availability string   `json:"availability"`
				DisplayName  string   `json:"display_name"`
				Specialties  []string `json:"specialties"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || (input.Availability != "available" && input.Availability != "busy" && input.Availability != "away" && input.Availability != "offline") || len(input.DisplayName) > 50 {
				writeError(w, r, http.StatusBadRequest, "INVALID_STATUS", "Agent status or profile is invalid", nil)
				return
			}
			profile := model.SupportAgentProfile{UserID: user.ID, Availability: input.Availability, LastActivity: time.Now().UTC()}
			if err := db.Where("user_id = ?", user.ID).Assign(map[string]any{"availability": input.Availability, "last_activity": profile.LastActivity, "display_name": strings.TrimSpace(input.DisplayName), "specialties": input.Specialties}).FirstOrCreate(&profile).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update agent status", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, profile)
		case "metrics":
			if !user.IsAdmin() {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator access required", nil)
				return
			}
			var open, resolved, agents, activeChats int64
			db.Model(&model.Ticket{}).Where("status IN ?", []string{model.StatusOpen, model.StatusInProgress, model.StatusAwaitingAgent}).Count(&open)
			db.Model(&model.Ticket{}).Where("status = ?", model.StatusResolved).Count(&resolved)
			db.Model(&model.SupportAgentProfile{}).Where("availability = ?", "available").Count(&agents)
			db.Model(&model.SupportChatSession{}).Where("status = ?", "open").Count(&activeChats)
			writeSuccess(w, r, http.StatusOK, map[string]int64{"open_tickets": open, "resolved_tickets": resolved, "available_agents": agents, "active_chats": activeChats})
		default:
			var profiles []model.SupportAgentProfile
			if err := db.Order("availability ASC, display_name ASC").Find(&profiles).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list agents", nil)
				return
			}
			inactiveMinutes := 15
			if cfg != nil && cfg.Support.AgentInactivityMin > 0 {
				inactiveMinutes = cfg.Support.AgentInactivityMin
			}
			inactiveBefore := time.Now().UTC().Add(-time.Duration(inactiveMinutes) * time.Minute)
			for i := range profiles {
				if profiles[i].Availability == "available" && profiles[i].LastActivity.Before(inactiveBefore) {
					profiles[i].Availability = "away"
				}
			}
			writeSuccess(w, r, http.StatusOK, profiles)
		}
	}
}

// CannedResponseAPI implements system and personal response management.
func CannedResponseAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportStaff(user) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Support staff access required", nil)
			return
		}
		id := chi.URLParam(r, "id")
		if action == "list" {
			var rows []model.SupportCannedResponse
			if err := db.Where("active = ? AND (scope = ? OR owner_id = ?)", true, "system", user.ID).Order("category, title").Find(&rows).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list responses", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, rows)
			return
		}
		if action == "create" || action == "update" {
			var row model.SupportCannedResponse
			if decodeIdentityRequest(w, r, &row) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Response details are invalid", nil)
				return
			}
			row.Title, row.Content = strings.TrimSpace(row.Title), strings.TrimSpace(row.Content)
			if row.Title == "" || row.Content == "" || len(row.Title) > 200 || len(row.Content) > 10000 {
				writeError(w, r, http.StatusBadRequest, "INVALID_RESPONSE", "Response title or content is invalid", nil)
				return
			}
			if row.Scope == "" {
				row.Scope = "personal"
			}
			if row.Scope != "personal" && row.Scope != "system" {
				writeError(w, r, http.StatusBadRequest, "INVALID_SCOPE", "Response scope is invalid", nil)
				return
			}
			if row.Scope == "system" && !user.IsAdmin() {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator access required", nil)
				return
			}
			if row.Scope == "personal" {
				row.OwnerID = user.ID
			}
			row.Active = true
			if action == "create" {
				if err := db.Create(&row).Error; err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create response", nil)
					return
				}
				writeSuccess(w, r, http.StatusCreated, row)
				return
			}
			var existing model.SupportCannedResponse
			if err := db.First(&existing, id).Error; err != nil || (!user.IsAdmin() && existing.OwnerID != user.ID) {
				writeError(w, r, http.StatusNotFound, "RESPONSE_NOT_FOUND", "Response does not exist", nil)
				return
			}
			row.ID, row.CreatedAt = existing.ID, existing.CreatedAt
			if err := db.Save(&row).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update response", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, row)
			return
		}
		var existing model.SupportCannedResponse
		if err := db.First(&existing, id).Error; err != nil || (!user.IsAdmin() && existing.OwnerID != user.ID) {
			writeError(w, r, http.StatusNotFound, "RESPONSE_NOT_FOUND", "Response does not exist", nil)
			return
		}
		if existing.Scope == "system" && !user.IsAdmin() {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator access required", nil)
			return
		}
		if err := db.Delete(&existing).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to delete response", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"deleted": true})
	}
}

// BotPrescreen applies deterministic keyword matching and returns editable ticket suggestions.
func BotPrescreen(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg != nil && !cfg.Support.BotEnabled {
			writeError(w, r, http.StatusServiceUnavailable, "BOT_DISABLED", "Automated support is unavailable", nil)
			return
		}
		var input struct {
			Message string   `json:"message"`
			Tried   []string `json:"tried"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Issue description is invalid", nil)
			return
		}
		message := strings.TrimSpace(input.Message)
		maxChars := 10000
		if cfg != nil && cfg.Support.MaxTicketChars > 0 {
			maxChars = cfg.Support.MaxTicketChars
		}
		if message == "" || len(message) > maxChars {
			writeError(w, r, http.StatusBadRequest, "INVALID_DESCRIPTION", "Issue description exceeds the configured limit", nil)
			return
		}
		lower := strings.ToLower(message)
		category, priority := model.TicketCategoryGeneral, model.PriorityMedium
		solutions := []string{"Review the support documentation and include exact reproduction steps.", "Check recent service status and repeat the operation in a fresh session.", "Record the full error, timestamp, and expected result for support."}
		switch {
		case containsAny(lower, "verified badge", "official image", "publisher verification", "verified publisher"):
			category, solutions = model.TicketCategoryVerify, []string{"Submit a verification request with links proving ownership of the publisher namespace.", "Confirm the namespace and publisher names match the official project identity.", "Gather official project links and maintainer contact details for the verification request."}
		case containsAny(lower, "cve", "vulnerability", "compromised", "security scan"):
			category, solutions = model.TicketCategorySecurity, []string{"Include the affected image digest and private reproduction details; do not include credentials.", "Check whether the finding is present in the latest scan for the immutable digest.", "If compromise is suspected, rotate affected credentials and report the time and scope."}
		case containsAny(lower, "quota", "storage full", "billing", "subscription"):
			category, solutions = model.TicketCategoryBilling, []string{"Check current namespace quota usage and include the affected registry and repository.", "Remove unreferenced tags or manifests if retention rules permit.", "Include expected storage needs and the namespace when requesting a quota change."}
		case containsAny(lower, "login", "password", "account", "robot token", "permission denied"):
			category, solutions = model.TicketCategoryAccount, []string{"Verify token scope and expiry, then retry with a newly issued scoped token if needed.", "Confirm the account is active and that the token has access to the target repository.", "Try signing in through the configured identity provider and check its account mapping."}
		case containsAny(lower, "docker push", "docker pull", "manifest", "blob upload", "digest mismatch", "incus image"):
			category, solutions = model.TicketCategoryTechnical, []string{"Confirm the registry URL, repository name, token scope, and image digest.", "Retry after refreshing the scoped token and check the response status from the registry.", "Compare the manifest digest and client output, then retry the operation with a current client."}
		}
		if containsAny(lower, "urgent", "production down", "critical", "asap") {
			priority = model.PriorityCritical
		}
		attempt := len(input.Tried) + 1
		maxAttempts := 3
		if cfg != nil && cfg.Support.BotMaxAttempts > 0 {
			maxAttempts = cfg.Support.BotMaxAttempts
		}
		if maxAttempts < 1 {
			maxAttempts = 1
		}
		if maxAttempts > 5 {
			maxAttempts = 5
		}
		used := map[string]bool{}
		for _, prior := range input.Tried {
			used[strings.TrimSpace(prior)] = true
		}
		solution := ""
		for _, candidate := range solutions {
			if !used[candidate] {
				solution = candidate
				break
			}
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"resolved": false, "matched": true, "attempt": attempt, "max_attempts": maxAttempts, "ticket_required": attempt >= maxAttempts, "title": suggestTitle(message), "description": message, "category": category, "priority": priority, "solution": solution, "tried": input.Tried})
	}
}

func containsAny(value string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(value, needle) {
			return true
		}
	}
	return false
}

// SupportModePage toggles support mode for the current support agent or administrator.
func SupportModePage(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if !supportStaff(user) {
			http.Error(w, "Support staff access required", http.StatusForbidden)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid support mode request", http.StatusBadRequest)
			return
		}
		enabled, err := parseFormBool(r, "enabled", false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		profile := model.SupportAgentProfile{UserID: user.ID, Availability: "offline", LastActivity: time.Now().UTC()}
		if err := db.Where("user_id = ?", user.ID).Assign(map[string]any{"support_mode": enabled}).FirstOrCreate(&profile).Error; err != nil {
			http.Error(w, "Unable to update support mode", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/support/tickets"), http.StatusSeeOther)
	}
}

// CreateGuestSupportTicket creates an unlisted draft and emails its verification link.
func CreateGuestSupportTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || !cfg.Support.GuestTickets {
			writeError(w, r, http.StatusServiceUnavailable, "GUEST_TICKETS_DISABLED", "Guest tickets are disabled", nil)
			return
		}
		if !cfg.SMTP.Enabled {
			writeError(w, r, http.StatusServiceUnavailable, "EMAIL_VERIFICATION_UNAVAILABLE", "Guest tickets require configured email delivery", nil)
			return
		}
		if cfg.Support.RateLimit.GuestTicketCreate > 0 && supportRateLimited(cfg, r, "guest-ticket-create", cfg.Support.RateLimit.GuestTicketCreate, time.Hour) {
			supportRateError(w, r)
			return
		}
		var input struct {
			Email       string `json:"email"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Category    string `json:"category"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Ticket details are invalid", nil)
			return
		}
		address, err := normalizedAccountEmail(input.Email)
		input.Title, input.Description = strings.TrimSpace(input.Title), strings.TrimSpace(input.Description)
		if err != nil || input.Title == "" || len(input.Title) > 200 || input.Description == "" || len(input.Description) > 10000 {
			writeError(w, r, http.StatusBadRequest, "INVALID_TICKET", "Email, title, or description is invalid", nil)
			return
		}
		if input.Category == "" {
			input.Category = model.TicketCategoryGeneral
		}
		if !validTicketCategory(input.Category) {
			writeError(w, r, http.StatusBadRequest, "INVALID_CATEGORY", "Ticket category is invalid", nil)
			return
		}
		var random [32]byte
		if _, err := rand.Read(random[:]); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create verification link", nil)
			return
		}
		token := hex.EncodeToString(random[:])
		sum := sha256.Sum256([]byte(token))
		tokenHash := hex.EncodeToString(sum[:])
		guestOwner, err := guestTicketOwner(db, tokenHash)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to prepare guest ticket", nil)
			return
		}
		ticket := model.Ticket{UserID: guestOwner.ID, GuestEmail: address, Title: input.Title, Description: input.Description, Category: input.Category, Priority: model.PriorityMedium, Status: model.StatusDraft}
		now := time.Now().UTC()
		ttl := cfg.Auth.EmailVerifyTTL
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		guest := model.GuestSupportTicket{Email: address, TokenHash: tokenHash, ExpiresAt: now.Add(ttl)}
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&ticket).Error; err != nil {
				return err
			}
			guest.TicketID = ticket.ID
			return tx.Create(&guest).Error
		})
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create guest support request", nil)
			return
		}
		url := (&PublicPages{cfg: cfg}).buildURL(r, "/support/verify?token="+token)
		if url == "" || sendVerificationEmail(cfg, address, url) != nil {
			_ = db.Delete(&guest).Error
			_ = db.Delete(&ticket).Error
			writeError(w, r, http.StatusServiceUnavailable, "EMAIL_DELIVERY_FAILED", "Unable to send the verification email", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]string{"message": "Check your email to verify and submit the support ticket."})
	}
}

func guestTicketOwner(db *gorm.DB, tokenHash string) (model.User, error) {
	const username = "casreg-guest-support"
	const email = "guest-support@invalid.casreg"
	var owner model.User
	if err := db.Where("username = ?", username).First(&owner).Error; err == nil {
		if owner.Email != email || owner.IsActive {
			return model.User{}, errors.New("reserved guest ticket owner is unavailable")
		}
		return owner, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return model.User{}, err
	}
	owner = model.User{Username: username, Email: email, PasswordHash: tokenHash, Role: model.RoleUser, IsActive: false, Status: "disabled", Visibility: model.VisibilityHidden}
	if err := db.Create(&owner).Error; err != nil {
		return model.User{}, err
	}
	return owner, nil
}

// SaveTicketDraft persists a private ticket draft for periodic client autosave.
func SaveTicketDraft(cfg *config.Config, db *gorm.DB, create bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var input struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Category    string `json:"category"`
			Priority    string `json:"priority"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Draft details are invalid", nil)
			return
		}
		input.Title, input.Description = strings.TrimSpace(input.Title), strings.TrimSpace(input.Description)
		maxChars := 10000
		if cfg != nil && cfg.Support.MaxTicketChars > 0 {
			maxChars = cfg.Support.MaxTicketChars
		}
		if len(input.Title) > 200 || len(input.Description) > maxChars || (input.Category != "" && !validTicketCategory(input.Category)) {
			writeError(w, r, http.StatusBadRequest, "INVALID_DRAFT", "Draft fields exceed their limits", nil)
			return
		}
		if input.Priority == "" {
			input.Priority = model.PriorityMedium
		}
		if input.Priority != model.PriorityLow && input.Priority != model.PriorityMedium && input.Priority != model.PriorityHigh && input.Priority != model.PriorityCritical {
			writeError(w, r, http.StatusBadRequest, "INVALID_PRIORITY", "Draft priority is invalid", nil)
			return
		}
		if input.Category == "" {
			input.Category = model.TicketCategoryGeneral
		}
		if create {
			ticket := model.Ticket{UserID: user.ID, Title: input.Title, Description: input.Description, Category: input.Category, Priority: input.Priority, Status: model.StatusDraft}
			if err := db.Create(&ticket).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save draft", nil)
				return
			}
			writeSuccess(w, r, http.StatusCreated, ticket)
			return
		}
		var ticket model.Ticket
		if err := db.Where("id = ? AND user_id = ? AND status = ?", chi.URLParam(r, "id"), user.ID, model.StatusDraft).First(&ticket).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "DRAFT_NOT_FOUND", "Draft does not exist", nil)
			return
		}
		ticket.Title, ticket.Description, ticket.Category, ticket.Priority = input.Title, input.Description, input.Category, input.Priority
		if err := db.Save(&ticket).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save draft", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, ticket)
	}
}

// SubmitTicketDraft publishes an owned draft to the support queue.
func SubmitTicketDraft(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var ticket model.Ticket
		if err := db.Where("id = ? AND user_id = ? AND status = ?", chi.URLParam(r, "id"), user.ID, model.StatusDraft).First(&ticket).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "DRAFT_NOT_FOUND", "Draft does not exist", nil)
			return
		}
		if ticket.Title == "" || ticket.Description == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_DRAFT", "Title and description are required before submission", nil)
			return
		}
		maxChars := 10000
		if cfg != nil && cfg.Support.MaxTicketChars > 0 {
			maxChars = cfg.Support.MaxTicketChars
		}
		if len(ticket.Description) > maxChars {
			writeError(w, r, http.StatusBadRequest, "INVALID_DRAFT", "Description exceeds the configured ticket limit", nil)
			return
		}
		if cfg != nil && cfg.Support.RateLimit.UserTicketCreate > 0 && supportRateLimited(cfg, r, "user-ticket-create", cfg.Support.RateLimit.UserTicketCreate, time.Hour) {
			supportRateError(w, r)
			return
		}
		if err := db.Model(&ticket).Update("status", model.StatusOpen).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to submit draft", nil)
			return
		}
		ticket.Status = model.StatusOpen
		_ = model.CreateAuditLog(db, user.ID, "ticket.created", model.AuditEntityTicket, ticket.ID, ticket.Title, "Ticket draft submitted", "", model.AuditCategoryData)
		notifySupportTicketAgents(db, ticket.ID)
		writeSuccess(w, r, http.StatusOK, ticket)
	}
}

func notifySupportTicketAgents(db *gorm.DB, ticketID uint) {
	var agents []model.User
	if db.Where("role IN ? AND is_active = ?", []string{model.RoleSupport, model.RoleAdmin}, true).Find(&agents).Error != nil {
		return
	}
	for _, agent := range agents {
		_ = model.CreateUserNotification(db, agent.ID, model.NotificationTypeSupport, "New support ticket", "Ticket #"+strconv.FormatUint(uint64(ticketID), 10)+" is waiting for a response.", model.NotificationSeverityInfo)
	}
}

type guestSupportTicketView struct {
	Name      string
	BaseURL   string
	Language  string
	Dir       string
	Theme     string
	NextTheme string
	CSRF      string
	Title     string
	Status    string
	Comments  []model.TicketComment
	Token     string
	Verified  bool
}

type GuestSupportVerificationResponse struct {
	Verified bool                  `json:"verified"`
	Status   string                `json:"status"`
	Comments []model.TicketComment `json:"comments"`
	Message  string                `json:"message"`
}

type GuestSupportTicketActionRequest struct {
	Action  string `json:"action"`
	Comment string `json:"comment,omitempty"`
}

type GuestSupportTicketActionResponse struct {
	Message string `json:"message"`
}

// VerifyGuestSupportTicket shows the email verification state without changing it.
func VerifyGuestSupportTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(server.Assets, "support_guest_ticket.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if parseErr != nil {
			http.Error(w, "Support ticket is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		token := guestSupportToken(r)
		if len(token) != 64 {
			writeError(w, r, http.StatusBadRequest, "INVALID_TOKEN", "Verification token is invalid", nil)
			return
		}
		sum := sha256.Sum256([]byte(token))
		tokenHash := hex.EncodeToString(sum[:])
		var guest model.GuestSupportTicket
		if err := db.Where("token_hash = ?", tokenHash).First(&guest).Error; err != nil || (guest.VerifiedAt == nil && !guest.ExpiresAt.After(time.Now().UTC())) {
			writeError(w, r, http.StatusGone, "VERIFICATION_EXPIRED", "Verification link is invalid or expired", nil)
			return
		}
		var ticket model.Ticket
		if db.First(&ticket, guest.TicketID).Error == nil {
			var comments []model.TicketComment
			if guest.VerifiedAt != nil {
				comments, _ = ticket.GetComments(db, false)
			}
			verified := guest.VerifiedAt != nil
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Referrer-Policy", "no-referrer")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if r.Method != http.MethodHead {
					language := accountLanguage(cfg, r)
					theme := validThemeCookie(r)
					view := guestSupportTicketView{Name: cfg.Application.Name, BaseURL: resolvedBaseURL(r, cfg), Language: language, Dir: languageDirection(language), Theme: theme, NextTheme: nextPublicTheme(theme), CSRF: middleware.CSRFTokenFromContext(r), Title: ticket.Title, Status: ticket.Status, Comments: comments, Token: token, Verified: verified}
					data := publicShellTemplateData(view, cfg, r, view.Title, "View or reply to your verified support request.")
					data["ApplicationName"] = view.Name
					data["Mode"] = "support"
					data["Robots"] = "noindex,nofollow"
					if err := executePageTemplate(w, page, data); err != nil {
						return
					}
				}
			} else {
				writeSuccess(w, r, http.StatusOK, GuestSupportVerificationResponse{Verified: verified, Status: ticket.Status, Comments: comments, Message: "Verification requires an explicit POST confirmation."})
			}
			return
		}
		writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Guest ticket does not exist", nil)
	}
}

// ReplyToGuestSupportTicket accepts a comment authorized by the email bearer link.
func ReplyToGuestSupportTicket(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		token := guestSupportToken(r)
		if len(token) != 64 {
			http.Error(w, "Guest ticket link is invalid", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(token))
		var guest model.GuestSupportTicket
		if err := db.Where("token_hash = ?", hex.EncodeToString(sum[:])).First(&guest).Error; err != nil {
			http.Error(w, "Guest ticket link is unavailable", http.StatusForbidden)
			return
		}
		action, comment := "reply", ""
		if strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Reply is invalid", http.StatusBadRequest)
				return
			}
			if r.FormValue("action") != "" {
				action = r.FormValue("action")
			}
			comment = r.FormValue("comment")
		} else {
			var input GuestSupportTicketActionRequest
			if decodeIdentityRequest(w, r, &input) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Reply is invalid", nil)
				return
			}
			if input.Action != "" {
				action = input.Action
			}
			comment = input.Comment
		}
		if action == "verify" {
			if guest.VerifiedAt != nil {
				writeSuccess(w, r, http.StatusOK, map[string]string{"message": "Email is already verified."})
				return
			}
			if !guest.ExpiresAt.After(time.Now().UTC()) {
				writeError(w, r, http.StatusGone, "VERIFICATION_EXPIRED", "Verification link has expired", nil)
				return
			}
			now := time.Now().UTC()
			err := db.Transaction(func(tx *gorm.DB) error {
				result := tx.Model(&model.GuestSupportTicket{}).Where("id = ? AND verified_at IS NULL AND expires_at > ?", guest.ID, now).Update("verified_at", now)
				if result.Error != nil {
					return result.Error
				}
				if result.RowsAffected != 1 {
					return gorm.ErrRecordNotFound
				}
				return tx.Model(&model.Ticket{}).Where("id = ? AND status = ?", guest.TicketID, model.StatusDraft).Update("status", model.StatusOpen).Error
			})
			if err != nil {
				writeError(w, r, http.StatusGone, "VERIFICATION_EXPIRED", "Verification link is invalid or expired", nil)
				return
			}
			var ticket model.Ticket
			if db.First(&ticket, guest.TicketID).Error == nil {
				_ = model.CreateAuditLog(db, 0, "ticket.guest_verified", model.AuditEntityTicket, ticket.ID, ticket.Title, "Guest ticket email verified", "", model.AuditCategoryData)
				notifySupportTicketAgents(db, ticket.ID)
				_ = sendSupportTicketEmail(cfg, db, 0, guest.Email, "Support request received: "+ticket.Title, "Your email is verified and your support request has been submitted.", "", supportTicketEmailPreference)
			}
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				http.Redirect(w, r, pagePath(r, cfg, "/support/verify?token="+url.QueryEscape(token)), http.StatusSeeOther)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]string{"message": "Email verified. The support request has been submitted."})
			return
		}
		if action != "reply" {
			writeError(w, r, http.StatusBadRequest, "INVALID_ACTION", "Guest support action is invalid", nil)
			return
		}
		if guest.VerifiedAt == nil {
			http.Error(w, "Verify the email address before replying", http.StatusForbidden)
			return
		}
		var ticket model.Ticket
		if err := db.First(&ticket, guest.TicketID).Error; err != nil {
			http.NotFound(w, r)
			return
		}
		comment = strings.TrimSpace(comment)
		if comment == "" || len(comment) > 20000 {
			http.Error(w, "Enter a reply within the 20,000-character limit", http.StatusBadRequest)
			return
		}
		if _, err := ticket.AddComment(db, ticket.UserID, comment, false); err != nil {
			http.Error(w, "Unable to add reply", http.StatusConflict)
			return
		}
		_ = sendSupportTicketEmail(cfg, db, 0, guest.Email, "Support ticket update: "+ticket.Title, "A reply was added to your support ticket. Open your verified support link to view the conversation.", "", supportTicketEmailPreference)
		var agents []model.User
		if db.Where("role IN ? AND is_active = ?", []string{model.RoleSupport, model.RoleAdmin}, true).Find(&agents).Error == nil {
			for _, agent := range agents {
				_ = model.CreateUserNotification(db, agent.ID, model.NotificationTypeSupport, "Guest ticket updated", "A guest replied to ticket #"+strconv.FormatUint(uint64(ticket.ID), 10)+".", model.NotificationSeverityInfo)
			}
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, pagePath(r, cfg, "/support/verify?token="+url.QueryEscape(token)), http.StatusSeeOther)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]string{"message": "Reply added."})
	}
}

func guestSupportToken(r *http.Request) string {
	if token := r.URL.Query().Get("token"); token != "" {
		return token
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return parts[1]
	}
	return ""
}

func suggestTitle(value string) string {
	line := strings.TrimSpace(strings.SplitN(value, "\n", 2)[0])
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

// UploadTicketAttachment stores an attachment through the configured storage backend.
func UploadTicketAttachment(cfg *config.Config, db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		if !supportStaff(user) && ticket.UserID != user.ID {
			writeError(w, r, http.StatusNotFound, "TICKET_NOT_FOUND", "Ticket does not exist", nil)
			return
		}
		if cfg != nil && !cfg.Support.FileAttachments {
			writeError(w, r, http.StatusForbidden, "ATTACHMENTS_DISABLED", "Ticket attachments are disabled", nil)
			return
		}
		sizeLimit := supportAttachmentSizeLimit(cfg, user)
		r.Body = http.MaxBytesReader(w, r.Body, sizeLimit+(1<<20))
		if err := r.ParseMultipartForm(sizeLimit + (1 << 20)); err != nil {
			writeError(w, r, http.StatusRequestEntityTooLarge, "ATTACHMENT_TOO_LARGE", "Attachment exceeds the configured limit", nil)
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_ATTACHMENT", "An attachment file is required", nil)
			return
		}
		defer func() {
			if err := file.Close(); err != nil {
				logrus.WithError(err).Warn("Unable to close support attachment upload")
			}
		}()
		if header.Size <= 0 || header.Size > sizeLimit {
			writeError(w, r, http.StatusRequestEntityTooLarge, "ATTACHMENT_TOO_LARGE", "Attachment exceeds the configured limit", nil)
			return
		}
		name := filepath.Base(header.Filename)
		if name == "." || name == string(filepath.Separator) || len(name) > 255 {
			writeError(w, r, http.StatusBadRequest, "INVALID_ATTACHMENT", "Attachment filename is invalid", nil)
			return
		}
		content, err := io.ReadAll(io.LimitReader(file, sizeLimit+1))
		if err != nil || len(content) == 0 || int64(len(content)) > sizeLimit {
			writeError(w, r, http.StatusBadRequest, "INVALID_ATTACHMENT", "Attachment could not be read", nil)
			return
		}
		if err := scanSupportAttachment(content); err != nil {
			if errors.Is(err, errSupportScannerUnavailable) {
				writeError(w, r, http.StatusServiceUnavailable, "ATTACHMENT_SCANNER_UNAVAILABLE", "Attachment scanning is unavailable; the file was not stored", nil)
				return
			}
			if errors.Is(err, errSupportMalwareDetected) {
				writeError(w, r, http.StatusUnprocessableEntity, "MALWARE_DETECTED", "Attachment failed malware scanning", nil)
				return
			}
			writeError(w, r, http.StatusServiceUnavailable, "ATTACHMENT_SCAN_FAILED", "Attachment could not be scanned; the file was not stored", nil)
			return
		}
		mediaType := http.DetectContentType(content[:min(len(content), 512)])
		if strings.HasPrefix(mediaType, "text/") {
			mediaType = mime.TypeByExtension(filepath.Ext(name))
			if mediaType == "" {
				mediaType = "text/plain"
			}
		}
		if !supportAttachmentAllowed(cfg, mediaType, name) {
			writeError(w, r, http.StatusUnsupportedMediaType, "ATTACHMENT_TYPE_NOT_ALLOWED", "Attachment type is not allowed", nil)
			return
		}
		stored, err := store.Put("support", strconv.FormatUint(uint64(ticket.ID), 10), bytes.NewReader(content), int64(len(content)))
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "STORAGE_ERROR", "Unable to store attachment", nil)
			return
		}
		attachment := model.TicketAttachment{TicketID: ticket.ID, OwnerID: user.ID, Name: name, MediaType: mediaType, Size: int64(len(content)), Digest: stored}
		if err := db.Create(&attachment).Error; err != nil {
			_ = store.Delete("support", strconv.FormatUint(uint64(ticket.ID), 10), stored)
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to record attachment", nil)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, pagePath(r, cfg, "/support/tickets/"+strconv.FormatUint(uint64(ticket.ID), 10)+"?notice=attachment"), http.StatusSeeOther)
			return
		}
		writeSuccess(w, r, http.StatusCreated, attachment)
	}
}

// DownloadTicketAttachment authorizes ticket visibility before streaming stored bytes.
func DownloadTicketAttachment(db *gorm.DB, store storage.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		ticket, ok := ticketForRequest(w, r, db, user)
		if !ok {
			return
		}
		var attachment model.TicketAttachment
		if err := db.Where("id = ? AND ticket_id = ?", chi.URLParam(r, "attachment_id"), ticket.ID).First(&attachment).Error; err != nil {
			http.NotFound(w, r)
			return
		}
		if !supportStaff(user) && attachment.OwnerID != user.ID && ticket.UserID != user.ID {
			http.NotFound(w, r)
			return
		}
		reader, err := store.Get("support", strconv.FormatUint(uint64(ticket.ID), 10), attachment.Digest)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() {
			if err := reader.Close(); err != nil {
				logrus.WithError(err).Warn("Unable to close support attachment download")
			}
		}()
		w.Header().Set("Content-Type", attachment.MediaType)
		w.Header().Set("Content-Length", strconv.FormatInt(attachment.Size, 10))
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", attachment.Name))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if _, err := io.Copy(w, reader); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
			return
		}
	}
}
