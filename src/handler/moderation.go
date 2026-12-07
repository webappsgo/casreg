package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

type moderationPageView struct {
	adminPageView
	Search, StatusFilter string
	User                 *moderationUserView
	Users                []moderationUserView
}

type moderationUserView struct {
	ID               uint                    `json:"id"`
	Username         string                  `json:"username"`
	AvatarURL        string                  `json:"avatar_url,omitempty"`
	MaskedEmail      string                  `json:"email"`
	Name             string                  `json:"name"`
	Bio              string                  `json:"bio,omitempty"`
	Role             string                  `json:"role"`
	Status           string                  `json:"status"`
	TwoFactorEnabled bool                    `json:"two_factor_enabled"`
	Sessions         []moderationSessionView `json:"sessions"`
	LoginHistory     []moderationLoginView   `json:"login_history"`
	APIActivity      []moderationAPIView     `json:"api_activity"`
}

type moderationSessionView struct{ Device, StartedAt, LastActiveAt string }
type moderationLoginView struct{ Timestamp, Result string }
type moderationAPIView struct {
	Date        string
	DisplayDate string
	Count       int64
}

func AdminModerationUsersPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, parseErr := parseAdminShellPage(templates, "server/template/page/admin_moderation_users.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if parseErr != nil {
			http.Error(w, "Moderation page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		language := accountLanguage(cfg, r)
		view := moderationPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.shell.user_moderation")), StatusFilter: r.URL.Query().Get("status"), Search: strings.TrimSpace(r.URL.Query().Get("q"))}
		view.Description = i18n.Translate(language, "admin.users.description")
		view.CurrentPage = "moderation"
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.Notice = map[string]string{"created": "Account created. Activation instructions are ready.", "active": "Account enabled.", "disabled": "Account disabled and sessions revoked.", "sessions-revoked": "Active sessions revoked.", "deleted": "Account disabled and removal scheduled in 30 days."}[r.URL.Query().Get("notice")]
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if idText := chi.URLParam(r, "id"); idText != "" {
			id, err := strconv.ParseUint(idText, 10, 64)
			if err != nil || id == 0 {
				http.NotFound(w, r)
				return
			}
			var user model.User
			if err := db.First(&user, id).Error; err != nil {
				http.NotFound(w, r)
				return
			}
			detail := toModerationUser(user)
			var enabledTOTP int64
			if err := db.Model(&model.TOTPSecret{}).Where("user_type = ? AND user_id = ? AND state = ?", "user", user.ID, "active").Count(&enabledTOTP).Error; err != nil {
				http.Error(w, "User security status is unavailable", http.StatusInternalServerError)
				return
			}
			detail.TwoFactorEnabled = enabledTOTP > 0
			view.User = &detail
			var sessions []model.UserSession
			if err := db.Where("user_id = ? AND revoked_at IS NULL AND expires_at > ?", user.ID, time.Now()).Order("started_at DESC").Limit(100).Find(&sessions).Error; err != nil {
				http.Error(w, "User sessions are unavailable", http.StatusInternalServerError)
				return
			}
			for _, session := range sessions {
				detail.Sessions = append(detail.Sessions, moderationSessionView{Device: "Browser or API client", StartedAt: formatTimeForRequest(r, session.StartedAt, language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone), LastActiveAt: formatTimeForRequest(r, session.LastActiveAt, language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)})
			}
			var events []model.UserActivity
			if err := db.Where("user_id = ? AND event_type = ? AND occurred_at >= ?", user.ID, "login", time.Now().AddDate(0, 0, -90)).Order("occurred_at DESC").Limit(20).Find(&events).Error; err != nil {
				http.Error(w, "User activity is unavailable", http.StatusInternalServerError)
				return
			}
			for _, event := range events {
				detail.LoginHistory = append(detail.LoginHistory, moderationLoginView{Timestamp: formatTimeForRequest(r, event.OccurredAt, language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone), Result: event.Result})
			}
			var apiEvents []model.UserActivity
			if err := db.Select("occurred_at").Where("user_id = ? AND event_type = ? AND occurred_at >= ?", user.ID, "api", time.Now().AddDate(0, 0, -30)).Find(&apiEvents).Error; err != nil {
				http.Error(w, "User activity is unavailable", http.StatusInternalServerError)
				return
			}
			dailyCounts := make(map[string]int64)
			for _, event := range apiEvents {
				dailyCounts[event.OccurredAt.UTC().Format("2006-01-02")]++
			}
			for day, count := range dailyCounts {
				location := i18n.ResolveTimeZone(displayTimezone(cfg, ""), middleware.IsTorRequest(r))
				activityDate, _ := time.ParseInLocation("2006-01-02", day, location)
				detail.APIActivity = append(detail.APIActivity, moderationAPIView{Date: day, DisplayDate: formatDateInZoneForRequest(r, activityDate, language, location), Count: count})
			}
			sort.Slice(detail.APIActivity, func(i, j int) bool { return detail.APIActivity[i].Date > detail.APIActivity[j].Date })
			view.User = &detail
		} else {
			query := db.Model(&model.User{})
			if view.StatusFilter != "" {
				query = query.Where("status = ?", view.StatusFilter)
			}
			if view.Search != "" {
				term := "%" + strings.ToLower(view.Search) + "%"
				query = query.Where("LOWER(username) LIKE ? OR LOWER(first_name) LIKE ? OR LOWER(last_name) LIKE ?", term, term, term)
			}
			var users []model.User
			if err := query.Order("id DESC").Limit(100).Find(&users).Error; err != nil {
				http.Error(w, "User records are unavailable", http.StatusInternalServerError)
				return
			}
			for _, user := range users {
				view.Users = append(view.Users, toModerationUser(user))
			}
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func toModerationUser(user model.User) moderationUserView {
	status := user.Status
	if status == "" {
		if user.IsActive {
			status = "active"
		} else {
			status = "disabled"
		}
	}
	return moderationUserView{ID: user.ID, Username: user.Username, MaskedEmail: maskEmail(user.Email), Name: strings.TrimSpace(user.FirstName + " " + user.LastName), Role: user.Role, Status: status}
}

func maskEmail(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "hidden"
	}
	mask := func(value string) string {
		runes := []rune(value)
		if len(runes) <= 1 {
			return "*"
		}
		return string(runes[0]) + strings.Repeat("*", len(runes)-2) + string(runes[len(runes)-1])
	}
	domain := strings.Split(parts[1], ".")
	if len(domain) > 1 {
		label := []rune(domain[0])
		if len(label) < 2 {
			domain[0] = "*"
		} else {
			domain[0] = string(label[0]) + strings.Repeat("*", len(label)-1)
		}
		return mask(parts[0]) + "@" + strings.Join(domain, ".")
	}
	return mask(parts[0]) + "@" + mask(parts[1])
}

func AdminModerateUser(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_USER_ID", "User identifier is invalid", nil)
			return
		}
		var user model.User
		if err := db.First(&user, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User does not exist", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeSuccess(w, r, http.StatusOK, toModerationUser(user))
		case http.MethodPatch:
			var request struct {
				Email     *string `json:"email"`
				FirstName *string `json:"first_name"`
				LastName  *string `json:"last_name"`
			}
			if decodeIdentityRequest(w, r, &request) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "User changes are invalid", nil)
				return
			}
			updates := map[string]any{}
			if request.Email != nil {
				parsed, parseErr := mail.ParseAddress(strings.TrimSpace(*request.Email))
				if parseErr != nil || parsed.Address != strings.TrimSpace(*request.Email) {
					writeError(w, r, http.StatusUnprocessableEntity, "INVALID_EMAIL", "Email address is invalid", nil)
					return
				}
				updates["email"] = parsed.Address
			}
			if request.FirstName != nil {
				updates["first_name"] = strings.TrimSpace(*request.FirstName)
			}
			if request.LastName != nil {
				updates["last_name"] = strings.TrimSpace(*request.LastName)
			}
			if len(updates) == 0 {
				writeError(w, r, http.StatusUnprocessableEntity, "EMPTY_UPDATE", "At least one supported profile field is required", nil)
				return
			}
			if err := db.Model(&user).Updates(updates).Error; err != nil {
				writeError(w, r, http.StatusConflict, "USER_UPDATE_FAILED", "User could not be updated", nil)
				return
			}
			if err := db.First(&user, user.ID).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Updated user could not be read", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"id": user.ID, "username": user.Username, "email": maskEmail(user.Email), "status": user.Status})
		case http.MethodDelete, http.MethodPost:
			var request struct {
				Confirm  config.Bool `json:"confirm"`
				Username string      `json:"username"`
				Reason   string      `json:"reason"`
			}
			if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				confirm, err := parseFormBool(r, "confirm", false)
				if err != nil {
					writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Deletion confirmation is invalid", nil)
					return
				}
				request.Confirm = config.Bool(confirm)
				request.Username = r.FormValue("username")
				request.Reason = r.FormValue("reason")
			} else if decodeIdentityRequest(w, r, &request) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Deletion confirmation is invalid", nil)
				return
			}
			if !bool(request.Confirm) || request.Username != user.Username || len([]rune(strings.TrimSpace(request.Reason))) < 10 || len([]rune(request.Reason)) > 500 {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_CONFIRMATION", "Confirm with the exact username and a reason between 10 and 500 characters", nil)
				return
			}
			admin := middleware.GetServerAdminFromContext(r.Context())
			if admin == nil {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
				return
			}
			ownedOrganizations, ownershipErr := privacyOwnedOrganizations(db, user.ID)
			if ownershipErr != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Organization ownership could not be checked", nil)
				return
			}
			if len(ownedOrganizations) > 0 {
				writeError(w, r, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", "Transfer ownership of each organization before deleting this account", map[string]any{"organizations": ownedOrganizations})
				return
			}
			purgeAfter := time.Now().UTC().Add(30 * 24 * time.Hour)
			err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Model(&user).Updates(map[string]any{"is_active": false, "status": "deleted", "deletion_scheduled_at": purgeAfter}).Error; err != nil {
					return err
				}
				now := time.Now().UTC()
				if err := tx.Model(&model.UserSession{}).Where("user_id = ? AND revoked_at IS NULL", user.ID).Update("revoked_at", now).Error; err != nil {
					return err
				}
				if err := tx.Create(&model.UserDeletion{UserID: user.ID, ActorID: admin.ID, Reason: strings.TrimSpace(request.Reason), PurgeAfter: purgeAfter}).Error; err != nil {
					return err
				}
				return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "schedule_user_deletion", EntityType: "user", EntityID: user.ID, EntityName: user.Username, Description: strings.TrimSpace(request.Reason), Severity: model.AuditSeverityWarning, Category: model.AuditCategorySecurity}).Error
			})
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Deletion could not be scheduled", nil)
				return
			}
			if r.Method == http.MethodPost {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/moderation/users/"+strconv.FormatUint(id, 10)+"?notice=deleted"), http.StatusSeeOther)
				return
			}
			writeSuccess(w, r, http.StatusAccepted, map[string]any{"id": user.ID, "status": "deleted", "purge_after": purgeAfter})
		default:
			w.Header().Set("Allow", "GET, PATCH, DELETE")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

func AdminUserAccess(cfg *config.Config, db *gorm.DB, enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_USER_ID", "User identifier is invalid", nil)
			return
		}
		var user model.User
		if err := db.First(&user, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User does not exist", nil)
			return
		}
		status := "disabled"
		if enabled {
			status = "active"
		}
		if enabled && user.Status == "deleted" {
			writeError(w, r, http.StatusConflict, "ACCOUNT_DELETION_SCHEDULED", "A deleted account cannot be re-enabled", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		changed := user.Status != status
		var revoked int64
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&user).Updates(map[string]any{"is_active": enabled, "status": status}).Error; err != nil {
				return err
			}
			if !enabled {
				now := time.Now().UTC()
				result := tx.Model(&model.UserSession{}).Where("user_id = ? AND revoked_at IS NULL", user.ID).Update("revoked_at", now)
				revoked = result.RowsAffected
				if result.Error != nil {
					return result.Error
				}
			}
			if admin != nil && changed {
				return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: map[bool]string{true: "enable_user", false: "disable_user"}[enabled], EntityType: "user", EntityID: user.ID, EntityName: user.Username, Description: "User account access changed", Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}).Error
			}
			return nil
		})
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Account access could not be changed", nil)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/moderation/users/"+strconv.FormatUint(id, 10)+"?notice="+status), http.StatusSeeOther)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"id": user.ID, "status": status, "changed": changed, "active_sessions_revoked": revoked})
	}
}

func AdminRevokeUserSessions(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			http.NotFound(w, r)
			return
		}
		var count int64
		admin := middleware.GetServerAdminFromContext(r.Context())
		err = db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&model.User{}).Where("id = ?", id).Count(&count).Error; err != nil || count == 0 {
				return gorm.ErrRecordNotFound
			}
			now := time.Now().UTC()
			result := tx.Model(&model.UserSession{}).Where("user_id = ? AND revoked_at IS NULL", id).Update("revoked_at", now)
			count = result.RowsAffected
			if result.Error != nil {
				return result.Error
			}
			if admin != nil {
				return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "revoke_sessions", EntityType: "user", EntityID: uint(id), Description: fmt.Sprintf("Revoked %d sessions", count), Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}).Error
			}
			return nil
		})
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/html") || strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/moderation/users/"+strconv.FormatUint(id, 10)+"?notice=sessions-revoked"), http.StatusSeeOther)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"revoked": count})
	}
}

type directUserRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
}

type directUserCreation struct {
	User          model.User
	ActivationURL string
	Delivery      string
}

func AdminCreateUser(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request directUserRequest
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "User details are invalid", nil)
			return
		}
		created, status, code, message := createDirectUser(cfg, db, r, request)
		if status != 0 {
			writeError(w, r, status, code, message, nil)
			return
		}
		var activationURL any = created.ActivationURL
		if created.Delivery == "sent" {
			activationURL = nil
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"id": created.User.ID, "username": created.User.Username, "email": maskEmail(created.User.Email), "status": created.User.Status, "activation_url": activationURL, "delivery": created.Delivery})
	}
}

func AdminCreateUserPage(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "User details are invalid", http.StatusBadRequest)
			return
		}
		created, status, _, message := createDirectUser(cfg, db, r, directUserRequest{Username: r.FormValue("username"), Email: r.FormValue("email"), Role: r.FormValue("role")})
		if status != 0 {
			http.Error(w, message, status)
			return
		}
		if created.Delivery == "sent" {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/users?notice=created"), http.StatusSeeOther)
			return
		}
		if activationLinkTemplateErr != nil {
			http.Error(w, "Activation link page is unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		language := accountLanguage(cfg, r)
		view := struct {
			adminPageView
			URL string
		}{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "auth.activation_link_title")), URL: created.ActivationURL}
		view.Description = i18n.Translate(language, "auth.activation_link_description")
		view.CurrentPage = "users"
		view.ApplicationName = cfg.Application.Name
		applyPageBranding(&view.ApplicationName, &view.Tagline, nil)
		w.WriteHeader(http.StatusCreated)
		renderAdminTemplate(w, activationLinkTemplate, view, r, cfg)
	}
}

var activationLinkTemplate, activationLinkTemplateErr = parseAdminShellPage(server.Assets, "server/template/page/activation_link.tmpl")

func createDirectUser(cfg *config.Config, db *gorm.DB, r *http.Request, request directUserRequest) (directUserCreation, int, string, string) {
	request.Username, request.Email = model.NormalizePublicName(request.Username), strings.TrimSpace(request.Email)
	address, parseErr := mail.ParseAddress(request.Email)
	if model.IsReservedPublicName(request.Username) {
		return directUserCreation{}, http.StatusConflict, "USER_EXISTS", "Unable to complete user creation"
	}
	if !model.PublicNameSyntaxValid(request.Username) || parseErr != nil || address.Address != request.Email {
		return directUserCreation{}, http.StatusUnprocessableEntity, "INVALID_USER", "Username or email is invalid"
	}
	var usernameCount int64
	if err := db.Model(&model.User{}).Where("LOWER(username) = ?", request.Username).Count(&usernameCount).Error; err != nil {
		return directUserCreation{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create activation"
	}
	var organizationCount int64
	if err := db.Model(&model.Organization{}).Where("LOWER(name) = ?", request.Username).Count(&organizationCount).Error; err != nil {
		return directUserCreation{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create activation"
	}
	if usernameCount > 0 || organizationCount > 0 {
		return directUserCreation{}, http.StatusConflict, "USER_EXISTS", "Unable to complete user creation"
	}
	origin, ok := activationURLOrigin(cfg, r)
	if !ok {
		return directUserCreation{}, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", "Configure server.public_origin or DOMAIN before creating accounts"
	}
	if request.Role == "" {
		request.Role = model.RoleUser
	}
	if request.Role != model.RoleUser && request.Role != "moderator" {
		return directUserCreation{}, http.StatusUnprocessableEntity, "INVALID_ROLE", "Role must be user or moderator"
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return directUserCreation{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create activation"
	}
	rawToken := hex.EncodeToString(tokenBytes)
	digest := sha256.Sum256([]byte(rawToken))
	now := time.Now().UTC()
	user := model.User{Username: request.Username, Email: request.Email, Role: request.Role, IsActive: false, Status: "pending_activation", Theme: "dark"}
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		if err := tx.Model(&user).Update("is_active", false).Error; err != nil {
			return err
		}
		return tx.Create(&model.UserActivation{TokenHash: hex.EncodeToString(digest[:]), UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}).Error
	})
	if err != nil {
		return directUserCreation{}, http.StatusConflict, "USER_EXISTS", "Unable to complete user creation"
	}
	activationURL := (&PublicPages{cfg: cfg}).buildURLFromOrigin(r, origin, "/server/auth/activate/"+rawToken)
	delivery := "unavailable"
	if cfg.SMTP.Enabled && sendActivationEmail(cfg, user.Email, activationURL) == nil {
		delivery = "sent"
	}
	return directUserCreation{User: user, ActivationURL: activationURL, Delivery: delivery}, 0, "", ""
}

func activationURLOrigin(cfg *config.Config, r *http.Request) (string, bool) {
	if cfg == nil {
		return "", false
	}
	if origin := validatedPublicOrigin(cfg.Server.PublicOrigin, isDevelopmentConfig(cfg)); origin != "" {
		return origin, true
	}
	if len(configuredPublicDomains(os.Getenv("DOMAIN"), isDevelopmentConfig(cfg))) == 0 {
		return "", false
	}
	origin := startupOrigin(cfg)
	return origin, origin != ""
}

func sendActivationEmail(cfg *config.Config, recipient, activationURL string) error {
	return sendTransactionalEmail(cfg, recipient, "Activate your "+cfg.Application.Name+" account", "Activate your account using this one-time link:", activationURL)
}

func sendVerificationEmail(cfg *config.Config, recipient, verificationURL string) error {
	return sendTransactionalEmail(cfg, recipient, "Verify your "+cfg.Application.Name+" email address", "Verify your email address using this one-time link:", verificationURL)
}

func sendTransactionalEmail(cfg *config.Config, recipient, subject, message, link string) error {
	from, err := mail.ParseAddress(cfg.SMTP.From)
	if err != nil {
		return err
	}
	to, err := mail.ParseAddress(recipient)
	if err != nil {
		return err
	}
	address := net.JoinHostPort(cfg.SMTP.Host, strconv.Itoa(cfg.SMTP.Port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if cfg.SMTP.UseTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: cfg.SMTP.Host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.Dial("tcp", address)
	}
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	client, err := smtp.NewClient(conn, cfg.SMTP.Host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if cfg.SMTP.UseSTARTTLS && !cfg.SMTP.UseTLS {
		if err := client.StartTLS(&tls.Config{ServerName: cfg.SMTP.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if cfg.SMTP.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", cfg.SMTP.Username, cfg.SMTP.Password, cfg.SMTP.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	if err := client.Rcpt(to.Address); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	prefix := strings.ReplaceAll(strings.ReplaceAll(cfg.SMTP.SubjectPrefix, "\r", ""), "\n", "")
	from.Name = cfg.SMTP.FromName
	fullSubject := strings.TrimSpace(prefix + " " + subject)
	_, err = fmt.Fprintf(writer, "From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n%s\r\n", from.String(), to.String(), fullSubject, message, link)
	closeErr := writer.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return client.Quit()
}

func UserActivationPage(db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	return UserActivationPageWithConfig(nil, db, templates, branding...)
}

func UserActivationPageWithConfig(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(templates, "activate.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if parseErr != nil {
			http.Error(w, "Activation page unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		valid := activationForToken(db, chi.URLParam(r, "token"))
		if !valid {
			serveOneShotNotFound(w, r, cfg, db, templates, "/server/auth/activate")
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			view := newAuthPageView(cfg, r, "auth.pages.activate_title", "auth.pages.activate_description")
			name, tagline := view.ApplicationName, ""
			applyPageBranding(&name, &tagline, branding)
			view.ApplicationName = name
			view.Token = chi.URLParam(r, "token")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if r.Method == http.MethodGet {
				_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
			}
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Password is invalid", http.StatusBadRequest)
			return
		}
		password := r.FormValue("password")
		view := newAuthPageView(cfg, r, "auth.pages.activate_title", "auth.pages.activate_description")
		view.Token = chi.URLParam(r, "token")
		if r.FormValue("password_confirm") != password {
			view.Error = i18n.Translate(view.Language, "auth.pages.password_mismatch")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
			return
		}
		if err := activateUserWithPolicy(db, chi.URLParam(r, "token"), password, model.PasswordPolicyFromConfig(cfg)); err != nil {
			if errors.Is(err, model.ErrInvalidNewPassword) {
				view.Error = i18n.Translate(view.Language, "auth.pages.password_policy_error")
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
				return
			}
			serveOneShotNotFound(w, r, cfg, db, templates, "/server/auth/activate")
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login?notice=activated"), http.StatusSeeOther)
	}
}

func UserActivationAPI(db *gorm.DB, configs ...*config.Config) http.HandlerFunc {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		token := chi.URLParam(r, "token")
		if r.Method == http.MethodGet {
			if !activationForToken(db, token) {
				writeError(w, r, http.StatusNotFound, "INVALID_ACTIVATION", "Activation link is invalid", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]string{"status": "valid"})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		var request struct {
			Password string `json:"password"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Activation request is invalid", nil)
			return
		}
		if err := activateUserWithPolicy(db, token, request.Password, model.PasswordPolicyFromConfig(cfg)); err != nil {
			if errors.Is(err, model.ErrInvalidNewPassword) {
				writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", err.Error(), nil)
				return
			}
			writeError(w, r, http.StatusNotFound, "INVALID_ACTIVATION", "Activation link is invalid", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]string{"status": "active"})
	}
}

func activationForToken(db *gorm.DB, token string) bool {
	digest := sha256.Sum256([]byte(token))
	var activation model.UserActivation
	return db.Where("token_hash = ? AND used_at IS NULL AND expires_at > ?", hex.EncodeToString(digest[:]), time.Now().UTC()).First(&activation).Error == nil
}

func activateUserWithPolicy(db *gorm.DB, token, password string, policy model.PasswordPolicy) error {
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	var user model.User
	now := time.Now().UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		var activation model.UserActivation
		if err := tx.Where("token_hash = ? AND used_at IS NULL AND expires_at > ?", hash, now).First(&activation).Error; err != nil {
			return err
		}
		if err := tx.First(&user, activation.UserID).Error; err != nil {
			return err
		}
		if user.Status != "pending_activation" || user.IsActive {
			return gorm.ErrRecordNotFound
		}
		if err := model.SetUserPasswordWithPolicy(tx, user.ID, password, policy, true); err != nil {
			return err
		}
		result := tx.Model(&model.UserActivation{}).Where("id = ? AND used_at IS NULL AND expires_at > ?", activation.ID, now).Update("used_at", now)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return tx.Model(&user).Updates(map[string]any{"email_verified": true, "is_active": true, "status": "active", "must_change_password": true}).Error
	})
}
