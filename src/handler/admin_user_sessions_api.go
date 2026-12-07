package handler

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminUserSessionItem struct {
	ID         uint      `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	Current    bool      `json:"current"`
}

// AdminUserSessionsAPI lists or revokes sessions owned by the authenticated administrator.
func AdminUserSessionsAPI(db *gorm.DB, revoke bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		username := chi.URLParam(r, "username")
		if username == "" {
			username = chi.URLParam(r, "admin_username")
		}
		if username != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator does not exist", nil)
			return
		}
		if revoke {
			adminRevokeSession(w, r, db, admin)
			return
		}
		var sessions []model.AdminSession
		if err := db.Where("admin_id = ? AND expires_at > ?", admin.ID, time.Now().UTC()).Order("last_active DESC").Find(&sessions).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list sessions", nil)
			return
		}
		currentHash := ""
		if cookie, err := r.Cookie(middleware.AdminSessionCookie); err == nil && cookie.Value != "" {
			currentHash = model.HashSessionToken(cookie.Value)
		}
		items := make([]adminUserSessionItem, 0, len(sessions))
		for _, session := range sessions {
			items = append(items, adminUserSessionItem{
				ID: session.ID, CreatedAt: session.CreatedAt, LastSeenAt: session.LastActive,
				IP: session.IPAddress, UserAgent: session.UserAgent,
				Current: currentHash != "" && sameSessionHash(session.TokenHash, currentHash),
			})
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"sessions": items})
	}
}

func adminRevokeSession(w http.ResponseWriter, r *http.Request, db *gorm.DB, admin *model.ServerAdmin) {
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id == 0 {
		writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
		return
	}
	var currentHash string
	if cookie, err := r.Cookie(middleware.AdminSessionCookie); err == nil {
		currentHash = model.HashSessionToken(cookie.Value)
	}
	now := time.Now().UTC()
	err = db.Transaction(func(tx *gorm.DB) error {
		var session model.AdminSession
		if err := tx.Where("id = ? AND admin_id = ? AND expires_at > ?", id, admin.ID, now).First(&session).Error; err != nil {
			return gorm.ErrRecordNotFound
		}
		if currentHash != "" && sameSessionHash(session.TokenHash, currentHash) {
			return errAdminCurrentSession
		}
		result := tx.Where("id = ? AND admin_id = ? AND expires_at > ?", id, admin.ID, now).Delete(&model.AdminSession{})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return tx.Create(&model.AuditLog{
			ActorKind: "admin", ActorID: admin.ID, Action: "admin.session_revoked",
			EntityType: "admin_session", EntityID: uint(id),
			Description: "Administrator session revoked by admin " + admin.Username,
			IPAddress:   middleware.OriginalPeerIP(r), UserAgent: r.UserAgent(),
			Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo,
			Category: model.AuditCategorySecurity,
		}).Error
	})
	if errors.Is(err, errAdminCurrentSession) {
		writeError(w, r, http.StatusConflict, "CURRENT_SESSION", "The current session cannot be revoked", nil)
		return
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(w, r, http.StatusNotFound, "SESSION_NOT_FOUND", "Session does not exist", nil)
		return
	}
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke session", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var errAdminCurrentSession = errors.New("cannot revoke current admin session")
