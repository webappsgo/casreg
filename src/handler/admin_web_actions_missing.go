package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// AdminAccountWebAction adapts administrator lifecycle forms to the account API.
func AdminAccountWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.ParseForm() != nil {
			http.Redirect(w, r, adminAccountReturn(r, cfg, "invalid"), http.StatusSeeOther)
			return
		}
		username := chi.URLParam(r, "username")
		method := http.MethodPost
		var body []byte
		var api http.HandlerFunc
		switch action {
		case "enable", "disable":
			reason := strings.TrimSpace(r.FormValue("reason"))
			if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
				http.Redirect(w, r, adminAccountReturn(r, cfg, "invalid"), http.StatusSeeOther)
				return
			}
			body, _ = json.Marshal(map[string]string{"reason": reason})
			api = AdminLifecycleAPI(db, action == "enable")
		case "delete":
			if r.FormValue("confirm") != username {
				http.Redirect(w, r, adminAccountReturn(r, cfg, "invalid"), http.StatusSeeOther)
				return
			}
			method = http.MethodDelete
			api = AdminDeleteAPI(db)
		default:
			http.NotFound(w, r)
			return
		}
		response := invokeActionAPI(r, method, body, map[string]string{"username": username}, api)
		if response.Code >= 200 && response.Code < 300 {
			http.Redirect(w, r, adminAccountReturn(r, cfg, "updated"), http.StatusSeeOther)
			return
		}
		notice := "failed"
		if response.Code == http.StatusBadRequest || response.Code == http.StatusUnprocessableEntity {
			notice = "invalid"
		}
		http.Redirect(w, r, adminAccountReturn(r, cfg, notice), http.StatusSeeOther)
	}
}

func adminAccountReturn(r *http.Request, cfg *config.Config, notice string) string {
	return pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/admins?notice="+url.QueryEscape(notice))
}

// AdminComplianceStandardsWeb adapts the standards form to the standards API.
func AdminComplianceStandardsWeb(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance?notice=invalid"), http.StatusSeeOther)
			return
		}
		standard := strings.TrimSpace(r.FormValue("standard"))
		enabled, err := config.ParseBool(r.FormValue("enabled"), false)
		if err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance?notice=invalid"), http.StatusSeeOther)
			return
		}
		body, _ := json.Marshal(map[string]any{"standard": standard, "enabled": enabled})
		response := invokeActionAPI(r, http.MethodPatch, body, nil, AdminComplianceStandardsAPI(cfg, db))
		notice := "saved"
		if response.Code < 200 || response.Code >= 300 {
			notice = "failed"
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance?notice="+notice), http.StatusSeeOther)
	}
}

// AdminComplianceReportWebAction requests an immutable report and returns to the dashboard.
func AdminComplianceReportWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance?notice=invalid"), http.StatusSeeOther)
			return
		}
		body, _ := json.Marshal(map[string]string{"standard": strings.TrimSpace(r.FormValue("standard"))})
		response := invokeActionAPI(r, http.MethodPost, body, nil, AdminComplianceReportAPI(cfg, db))
		if response.Code >= 200 && response.Code < 300 {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance?notice=report-queued"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance?notice=failed"), http.StatusSeeOther)
	}
}

// AdminModerationAction adapts user moderation forms to existing API handlers.
func AdminModerationAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			http.Redirect(w, r, moderationReturn(r, cfg, "invalid"), http.StatusSeeOther)
			return
		}
		id := chi.URLParam(r, "id")
		var api http.HandlerFunc
		method := http.MethodPost
		var body []byte
		switch action {
		case "delete":
			method, api = http.MethodDelete, AdminModerateUser(cfg, db)
			var user model.User
			if db == nil || db.Where("id = ?", id).First(&user).Error != nil || r.FormValue("confirm") != user.Username {
				http.Redirect(w, r, moderationReturn(r, cfg, "invalid"), http.StatusSeeOther)
				return
			}
			body, _ = json.Marshal(map[string]any{"confirm": true, "username": user.Username, "reason": strings.TrimSpace(r.FormValue("reason"))})
		case "disable", "enable":
			api = AdminUserAccess(cfg, db, action == "enable")
		case "sessions/revoke":
			api = AdminRevokeUserSessions(cfg, db)
		case "role":
			method, api = http.MethodPut, AdminAssignUserRoleAPI(db)
			body, _ = json.Marshal(map[string]string{"role": strings.TrimSpace(r.FormValue("role"))})
		case "password-reset":
			body, _ = json.Marshal(map[string]string{"reason": strings.TrimSpace(r.FormValue("reason"))})
			api = AdminModerationPasswordResetAPI(cfg, db)
		default:
			http.NotFound(w, r)
			return
		}
		response := invokeActionAPI(r, method, body, map[string]string{"id": id}, api)
		notice := "updated"
		if action == "delete" {
			notice = "deleted"
		}
		if response.Code < 200 || response.Code >= 300 {
			notice = "failed"
			if response.Code == http.StatusBadRequest || response.Code == http.StatusUnprocessableEntity {
				notice = "invalid"
			}
		}
		http.Redirect(w, r, moderationReturn(r, cfg, notice), http.StatusSeeOther)
	}
}

func moderationReturn(r *http.Request, cfg *config.Config, notice string) string {
	return pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/moderation/users/"+url.PathEscape(chi.URLParam(r, "id"))+"?notice="+url.QueryEscape(notice))
}

// AdminModerationPasswordResetAPI sends a one-hour reset link to a verified user.
func AdminModerationPasswordResetAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		if cfg == nil || db == nil || !cfg.SMTP.Enabled {
			writeError(w, r, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", "Password reset email is unavailable", nil)
			return
		}
		var input struct {
			Reason string `json:"reason"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) < 10 || utf8.RuneCountInString(strings.TrimSpace(input.Reason)) > 500 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Reason must contain 10 to 500 characters", nil)
			return
		}
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		var user model.User
		if err != nil || id == 0 || db.First(&user, id).Error != nil {
			writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User does not exist", nil)
			return
		}
		if !user.EmailVerified {
			writeError(w, r, http.StatusConflict, "EMAIL_NOT_VERIFIED", "User does not have a verified email address", nil)
			return
		}
		token, err := model.CreatePasswordReset(db, user.ID, time.Hour)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Password reset could not be issued", nil)
			return
		}
		if err := db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "user.password_reset_requested", EntityType: "user", EntityID: user.ID, EntityName: user.Username, Description: strings.TrimSpace(input.Reason), Severity: model.AuditSeverityWarning, Category: model.AuditCategorySecurity}).Error; err != nil {
			_ = model.InvalidatePasswordReset(db, token)
			writeError(w, r, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "Password reset could not be issued", nil)
			return
		}
		resetURL := (&PublicPages{cfg: cfg}).buildURL(r, "/server/auth/password/reset/"+token)
		message := "An administrator requested a password reset for your account. The link expires in one hour. If you did not expect this, contact the site administrator."
		if err := sendTransactionalEmail(cfg, user.Email, "Password Reset Request - "+cfg.Application.Name, message, resetURL); err != nil {
			_ = model.InvalidatePasswordReset(db, token)
			writeError(w, r, http.StatusServiceUnavailable, "EMAIL_DELIVERY_FAILED", "Password reset email could not be delivered", nil)
			return
		}
		if err := db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "user.password_reset_sent", EntityType: "user", EntityID: user.ID, EntityName: user.Username, Description: strings.TrimSpace(input.Reason), Severity: model.AuditSeverityWarning, Category: model.AuditCategorySecurity}).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "Password reset email was sent but its audit event could not be recorded", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]bool{"sent": true})
	}
}

// AdminI2PValidateWeb validates submitted I2P settings without persisting them.
func AdminI2PValidateWeb(cfg *config.Config, runtime OverlayAdminRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil {
			http.Error(w, "I2P configuration is unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.ParseForm() != nil {
			http.Redirect(w, r, overlayPagePath(r, cfg, "i2p", "invalid"), http.StatusSeeOther)
			return
		}
		candidate := i2pConfigJSON(cfg.Server.I2P)
		if value, err := config.ParseBool(r.FormValue("enabled"), false); err == nil {
			candidate.Enabled = config.Bool(value)
		} else {
			http.Redirect(w, r, overlayPagePath(r, cfg, "i2p", "invalid"), http.StatusSeeOther)
			return
		}
		if value, err := config.ParseBool(r.FormValue("expose"), false); err == nil {
			candidate.Expose = config.Bool(value)
		} else {
			http.Redirect(w, r, overlayPagePath(r, cfg, "i2p", "invalid"), http.StatusSeeOther)
			return
		}
		candidate.Binary, candidate.SAMAddress = r.FormValue("binary"), r.FormValue("sam_address")
		for _, item := range []struct {
			key  string
			dest *int
		}{{"virtual_port", &candidate.VirtualPort}, {"inbound_length", &candidate.InboundLength}, {"outbound_length", &candidate.OutboundLength}, {"inbound_quantity", &candidate.InboundQuantity}, {"outbound_quantity", &candidate.OutboundQuantity}, {"signature_type", &candidate.SignatureType}, {"bootstrap_timeout", &candidate.BootstrapTimeout}} {
			if value := r.FormValue(item.key); value != "" {
				number, err := strconv.Atoi(value)
				if err != nil {
					http.Redirect(w, r, overlayPagePath(r, cfg, "i2p", "invalid"), http.StatusSeeOther)
					return
				}
				*item.dest = number
			}
		}
		updated := candidate.apply(cfg.Server.I2P)
		if runtime == nil || len(runtime.ValidateI2PConfig(&updated)) != 0 {
			http.Redirect(w, r, overlayPagePath(r, cfg, "i2p", "invalid"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, overlayPagePath(r, cfg, "i2p", "validated"), http.StatusSeeOther)
	}
}

// AdminDNSCredentialsWeb adapts the write-only credential form to its API.
func AdminDNSCredentialsWeb(cfg *config.Config, db *gorm.DB, runtime sslRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/ssl?notice=invalid"), http.StatusSeeOther)
			return
		}
		credentials := map[string]string{}
		for name, values := range r.Form {
			if strings.HasPrefix(name, "dns_credential_") && len(values) > 0 && values[0] != "" {
				credentials[strings.TrimPrefix(name, "dns_credential_")] = values[0]
			}
		}
		if rows := strings.TrimSpace(r.FormValue("dns_credentials")); rows != "" {
			for _, row := range strings.Split(rows, "\n") {
				name, value, found := strings.Cut(strings.TrimSpace(row), "=")
				if found && strings.TrimSpace(name) != "" {
					credentials[strings.TrimSpace(name)] = strings.TrimSpace(value)
				}
			}
		}
		encodedCredentials, _ := json.Marshal(credentials)
		var rawCredentials map[string]json.RawMessage
		_ = json.Unmarshal(encodedCredentials, &rawCredentials)
		clear := false
		for _, value := range r.Form["clear"] {
			if parsed, err := config.ParseBool(value, false); err == nil && parsed {
				clear = true
			}
		}
		body, _ := json.Marshal(map[string]any{"credentials": rawCredentials, "clear": clear, "current_password": r.FormValue("current_password")})
		response := invokeActionAPI(r, http.MethodPatch, body, nil, AdminDNSCredentialsAPI(cfg, db, runtime))
		notice := "saved"
		if response.Code < 200 || response.Code >= 300 {
			notice = "failed"
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/ssl?notice="+notice), http.StatusSeeOther)
	}
}

// AdminLockedAccountUnlockWeb adapts an unlock form to the locked-account API.
func AdminLockedAccountUnlockWeb(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		status := applyIPSecurityPageAction(w, r, db, "unlock-account")
		notice := "updated"
		if status < 200 || status >= 300 {
			notice = "failed"
			if status == http.StatusNotFound {
				notice = "missing"
			}
			if status == http.StatusBadRequest || status == http.StatusUnprocessableEntity {
				notice = "invalid"
			}
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/locked-accounts?notice="+notice), http.StatusSeeOther)
	}
}

func invokeActionAPI(r *http.Request, method string, body []byte, params map[string]string, api http.HandlerFunc) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/action", bytes.NewReader(body)).WithContext(r.Context())
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if len(params) > 0 {
		route := chi.NewRouteContext()
		for key, value := range params {
			route.URLParams.Add(key, value)
		}
		req = req.WithContext(contextWithRoute(req, route))
	}
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	return response
}

func contextWithRoute(r *http.Request, route *chi.Context) context.Context {
	return context.WithValue(r.Context(), chi.RouteCtxKey, route)
}

// PublicCCPAOptOut sets the privacy opt-out cookie only when sale is enabled.
func PublicCCPAOptOut(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil || !cfg.Privacy.DataSold {
			http.NotFound(w, r)
			return
		}
		if r.ParseForm() != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}
		optOut, err := config.ParseBool(r.FormValue("ccpa_opt_out"), false)
		if err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}
		cookie := &http.Cookie{Name: "ccpa_opt_out", Path: "/", MaxAge: 31536000, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteLaxMode}
		if optOut {
			cookie.Value = "true"
			consent, marshalErr := json.Marshal(guestConsent{Essential: true, Timestamp: time.Now().Unix()})
			if marshalErr != nil {
				http.Error(w, "Unable to save privacy choice", http.StatusInternalServerError)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent)), Path: "/", MaxAge: 31536000, Secure: middleware.CookieSecure(r), HttpOnly: true, SameSite: http.SameSiteLaxMode})
		} else {
			cookie.MaxAge = -1
			cookie.Expires = time.Unix(1, 0)
		}
		http.SetCookie(w, cookie)
		http.Redirect(w, r, safePageReturn(r, "/server/privacy#ccpa-opt-out"), http.StatusSeeOther)
	}
}

// PublicAnnouncementDismiss records a dismissible announcement in a bounded cookie.
func PublicAnnouncementDismiss(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.ParseForm() != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}
		id := strings.TrimSpace(r.FormValue("id"))
		if id == "" || len(id) > 128 {
			http.Error(w, "Invalid announcement", http.StatusUnprocessableEntity)
			return
		}
		settings, err := readAnnouncementSettings(db)
		if err != nil {
			http.Error(w, "Announcements are unavailable", http.StatusServiceUnavailable)
			return
		}
		valid := false
		for _, announcement := range settings.Messages {
			if announcement.ID == id && announcement.Dismissible {
				valid = true
				break
			}
		}
		if !valid {
			http.NotFound(w, r)
			return
		}
		values := []string{}
		if cookie, err := r.Cookie("dismissed_announcements"); err == nil {
			for _, value := range strings.Split(cookie.Value, ",") {
				if value = strings.TrimSpace(value); value != "" && value != id {
					values = append(values, value)
				}
			}
		}
		values = append(values, id)
		if len(values) > 50 {
			values = values[len(values)-50:]
		}
		http.SetCookie(w, &http.Cookie{Name: "dismissed_announcements", Value: strings.Join(values, ","), Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, pagePath(r, cfg, safePageReturn(r, "/")), http.StatusSeeOther)
	}
}

func safePageReturn(r *http.Request, fallback string) string {
	value := strings.TrimSpace(r.FormValue("return_to"))
	if value == "" {
		if referer, err := url.Parse(strings.TrimSpace(r.Referer())); err == nil && referer.Host == r.Host && (referer.Scheme == "http" || referer.Scheme == "https") {
			value = referer.RequestURI()
		}
	}
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return fallback
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return fallback
	}
	return parsed.RequestURI()
}
