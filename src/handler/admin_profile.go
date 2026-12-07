package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminProfileResponse struct {
	ID                        uint       `json:"id"`
	Username                  string     `json:"username"`
	Email                     string     `json:"email"`
	EmailVerified             bool       `json:"email_verified"`
	NotificationEmail         string     `json:"notification_email"`
	NotificationEmailVerified bool       `json:"notification_email_verified"`
	IsPrimary                 bool       `json:"is_primary"`
	IsActive                  bool       `json:"is_active"`
	LastLogin                 *time.Time `json:"last_login,omitempty"`
	PasswordChangedAt         *time.Time `json:"password_changed_at,omitempty"`
}

// AdminProfileAPI reads or updates the authenticated administrator's profile
// and applies the password-change API action.
func AdminProfileAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if username := chi.URLParam(r, "username"); username != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator profile not found", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			var current model.ServerAdmin
			if err := db.Select("id", "username", "email", "email_verified", "notification_email", "notification_email_verified", "is_primary", "is_active", "last_login", "password_changed_at").First(&current, admin.ID).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read administrator profile", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, adminProfileResponse{ID: current.ID, Username: current.Username, Email: current.Email, EmailVerified: current.EmailVerified, NotificationEmail: current.NotificationEmail, NotificationEmailVerified: current.NotificationEmailVerified, IsPrimary: current.IsPrimary, IsActive: current.IsActive, LastLogin: current.LastLogin, PasswordChangedAt: current.PasswordChangedAt})
		case http.MethodPatch:
			request, err := decodeAdminProfileMutation(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Profile fields are invalid", nil)
				return
			}
			var current model.ServerAdmin
			if err := db.First(&current, admin.ID).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read administrator profile", nil)
				return
			}
			updated, err := patchAdminProfile(cfg, db, current, request, r)
			if err != nil {
				switch {
				case errors.Is(err, errAdminProfileCredentials):
					writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current credentials are invalid", nil)
				case errors.Is(err, errAdminProfileConflict):
					writeError(w, r, http.StatusConflict, "PROFILE_CONFLICT", "The requested profile value is unavailable", nil)
				case errors.Is(err, errAdminProfileInvalid):
					writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROFILE", "Profile fields are invalid", nil)
				case errors.Is(err, errAdminProfileOrigin):
					writeError(w, r, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", "A public server origin is required to verify this address", nil)
				case errors.Is(err, errAdminProfileDelivery):
					writeError(w, r, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "The verification email could not be sent", nil)
				default:
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update administrator profile", nil)
				}
				return
			}
			writeSuccess(w, r, http.StatusOK, adminProfileResponse{ID: updated.ID, Username: updated.Username, Email: updated.Email, EmailVerified: updated.EmailVerified, NotificationEmail: updated.NotificationEmail, NotificationEmailVerified: updated.NotificationEmailVerified, IsPrimary: updated.IsPrimary, IsActive: updated.IsActive, LastLogin: updated.LastLogin, PasswordChangedAt: updated.PasswordChangedAt})
		case http.MethodPost:
			if cfg == nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Password policy is unavailable", nil)
				return
			}
			var request struct {
				CurrentPassword string `json:"current_password"`
				NewPassword     string `json:"new_password"`
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxIdentityRequestBytes)
			decoder := json.NewDecoder(r.Body)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&request); err != nil || request.CurrentPassword == "" || request.NewPassword == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Current and new passwords are required", nil)
				return
			}
			if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request must contain one JSON object", nil)
				return
			}
			audit := model.AuditLog{IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent()}
			if err := model.ChangeAdminPasswordFromAPI(db, admin.ID, request.CurrentPassword, request.NewPassword, model.PasswordPolicyFromConfig(cfg), audit); err != nil {
				switch {
				case errors.Is(err, model.ErrInvalidCurrentPassword):
					writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
				case errors.Is(err, model.ErrInvalidNewPassword):
					writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PASSWORD", model.PasswordPolicyErrorMessage(err), nil)
				default:
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to change password", nil)
				}
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Allow", "GET, PATCH, POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

// AdminProfilePasswordWebAction changes the signed-in admin's password from
// the profile's CSRF-protected no-JavaScript form.
func AdminProfilePasswordWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		username := chi.URLParam(r, "username")
		if username != admin.Username {
			http.NotFound(w, r)
			return
		}
		if cfg == nil {
			http.Error(w, "Password policy is unavailable", http.StatusInternalServerError)
			return
		}
		profilePath := "/server/" + cfg.Server.AdminPath + "/" + username + "/profile"
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, profilePath+"?notice=password-error"), http.StatusSeeOther)
			return
		}
		if r.FormValue("new_password") == "" || r.FormValue("new_password") != r.FormValue("new_password_confirm") {
			http.Redirect(w, r, pagePath(r, cfg, profilePath+"?notice=password-error"), http.StatusSeeOther)
			return
		}
		cookie, err := r.Cookie(middleware.AdminSessionCookie)
		if err != nil || cookie.Value == "" {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		var session model.AdminSession
		if err := db.Where("admin_id = ? AND token_hash = ? AND expires_at > ?", admin.ID, model.HashSessionToken(cookie.Value), time.Now()).First(&session).Error; err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		audit := model.AuditLog{IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent()}
		err = model.ChangeAdminPasswordInSession(db, admin.ID, r.FormValue("current_password"), r.FormValue("new_password"), model.PasswordPolicyFromConfig(cfg), session.ID, audit)
		if err != nil {
			http.Redirect(w, r, pagePath(r, cfg, profilePath+"?notice=password-error"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, profilePath+"?notice=password-changed"), http.StatusSeeOther)
	}
}
