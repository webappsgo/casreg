package handler

import (
	"crypto/subtle"
	"io/fs"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type userSessionView struct {
	ID              uint
	IPAddress       string
	UserAgent       string
	Location        string
	StartedAt       string
	StartedAtISO    string
	LastActiveAt    string
	LastActiveAtISO string
	ExpiresAt       string
	ExpiresAtISO    string
	Current         bool
}

type userSessionAPIItem struct {
	ID           uint      `json:"id"`
	IPAddress    string    `json:"ip_address"`
	UserAgent    string    `json:"user_agent"`
	Location     string    `json:"location"`
	StartedAt    time.Time `json:"started_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Current      bool      `json:"current"`
}

type userSessionsPageView struct {
	ApplicationName string
	CSRF            string
	Language        string
	Sessions        []userSessionView
	Notice          string
	Error           string
}

// UserSessionsAPI lists or revokes sessions owned by the authenticated user.
func UserSessionsAPI(db *gorm.DB, revoke bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if revoke {
			id, err := strconv.ParseUint(chi.URLParam(r, "session_id"), 10, 64)
			if err != nil || id == 0 {
				writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
				return
			}
			now := time.Now().UTC()
			result := db.Model(&model.UserSession{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?", id, user.ID, now).Update("revoked_at", now)
			if result.Error != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke session", nil)
				return
			}
			if result.RowsAffected == 0 {
				writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
				return
			}
			current := false
			if cookie, err := r.Cookie(middleware.UserSessionCookie); err == nil {
				var session model.UserSession
				if db.Select("id", "token_hash").First(&session, id).Error == nil && sameSessionHash(session.TokenHash, model.HashSessionToken(cookie.Value)) {
					current = true
				}
			}
			setSessionRevocationHeaders(w, current)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var sessions []model.UserSession
		if err := db.Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", user.ID, time.Now().UTC()).Order("last_active_at DESC").Find(&sessions).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list sessions", nil)
			return
		}
		currentHash := ""
		if cookie, err := r.Cookie(middleware.UserSessionCookie); err == nil {
			currentHash = model.HashSessionToken(cookie.Value)
		}
		items := make([]userSessionAPIItem, 0, len(sessions))
		for _, session := range sessions {
			items = append(items, userSessionAPIItem{ID: session.ID, IPAddress: session.IPAddress, UserAgent: session.UserAgent, Location: session.Location, StartedAt: session.StartedAt, LastActiveAt: session.LastActiveAt, ExpiresAt: session.ExpiresAt, Current: currentHash != "" && sameSessionHash(session.TokenHash, currentHash)})
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"sessions": items})
	}
}

// UserSessionsPage renders active sessions and handles CSRF-protected revocation.
func UserSessionsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "user_sessions.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		if templateErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := userSessionsPageView{ApplicationName: cfg.Application.Name, CSRF: middleware.CSRFTokenFromContext(r), Language: language}
		if r.Method == http.MethodGet {
			switch r.URL.Query().Get("notice") {
			case "revoked":
				view.Notice = "user_sessions.notice.revoked"
			}
			switch r.URL.Query().Get("error") {
			case "not-found":
				view.Error = "user_sessions.error.not_found"
			case "revoke":
				view.Error = "user_sessions.error.revoke"
			}
		}
		if r.Method == http.MethodPost {
			id, err := strconv.ParseUint(chi.URLParam(r, "session_id"), 10, 64)
			if err != nil || id == 0 {
				http.Redirect(w, r, pagePath(r, cfg, "/users/security/sessions")+"?error=not-found", http.StatusSeeOther)
				return
			}
			now := time.Now().UTC()
			result := db.Model(&model.UserSession{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?", id, user.ID, now).Update("revoked_at", now)
			if result.Error != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/users/security/sessions")+"?error=revoke", http.StatusSeeOther)
				return
			}
			if result.RowsAffected == 0 {
				http.Redirect(w, r, pagePath(r, cfg, "/users/security/sessions")+"?error=not-found", http.StatusSeeOther)
				return
			}
			current := false
			var session model.UserSession
			if db.Select("id", "token_hash").First(&session, id).Error == nil {
				if cookie, err := r.Cookie(middleware.UserSessionCookie); err == nil && sameSessionHash(session.TokenHash, model.HashSessionToken(cookie.Value)) {
					current = true
				}
			}
			setSessionRevocationHeaders(w, current)
			if current {
				http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/users/security/sessions")+"?notice=revoked", http.StatusSeeOther)
			return
		}
		var sessions []model.UserSession
		if err := db.Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", user.ID, time.Now().UTC()).Order("last_active_at DESC").Find(&sessions).Error; err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		currentHash := ""
		if cookie, err := r.Cookie(middleware.UserSessionCookie); err == nil {
			currentHash = model.HashSessionToken(cookie.Value)
		}
		for _, session := range sessions {
			view.Sessions = append(view.Sessions, userSessionView{
				ID:              session.ID,
				IPAddress:       session.IPAddress,
				UserAgent:       session.UserAgent,
				Location:        session.Location,
				StartedAt:       formatTimeForRequest(r, session.StartedAt, language, user.Timezone, middleware.IsTorRequest(r), cfg.Server.Timezone),
				StartedAtISO:    session.StartedAt.UTC().Format(time.RFC3339),
				LastActiveAt:    formatTimeForRequest(r, session.LastActiveAt, language, user.Timezone, middleware.IsTorRequest(r), cfg.Server.Timezone),
				LastActiveAtISO: session.LastActiveAt.UTC().Format(time.RFC3339),
				ExpiresAt:       formatTimeForRequest(r, session.ExpiresAt, language, user.Timezone, middleware.IsTorRequest(r), cfg.Server.Timezone),
				ExpiresAtISO:    session.ExpiresAt.UTC().Format(time.RFC3339),
				Current:         currentHash != "" && sameSessionHash(session.TokenHash, currentHash),
			})
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		title := i18n.Translate(language, "user_sessions.title")
		description := i18n.Translate(language, "user_sessions.description")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, title, description)); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

func sameSessionHash(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
