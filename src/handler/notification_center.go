package handler

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path"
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

const notificationHistoryLimit = 100

type notificationCenterRow struct {
	ID        uint
	Type      string
	Title     string
	Message   string
	Severity  string
	Link      string
	ReadPath  string
	Read      bool
	CreatedAt string
	Timestamp string
}

type notificationCenterItem struct {
	ID        uint      `json:"id"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Severity  string    `json:"severity"`
	Link      string    `json:"link,omitempty"`
	Read      bool      `json:"read"`
	CreatedAt time.Time `json:"created_at"`
}

type notificationCenterData struct {
	Rows        []notificationCenterRow
	UnreadCount int64
	Notice      string
	Error       string
}

type adminNotificationCenterData struct {
	adminPageView
	Rows        []notificationCenterRow
	UnreadCount int64
}

// UserNotificationCenter renders the signed-in user's persistent notification history.
func UserNotificationCenter(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "user_notifications.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || !hasUserBrowserSession(db, r, user.ID) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		language := accountLanguage(cfg, r)
		preference := middleware.GetDisplayFormatPreference(r.Context())
		rows, unread, err := loadUserNotificationCenter(db, user.ID, language, notificationLocation(user, r, cfg.Server.Timezone), preference.DateFormat, preference.TimeFormat)
		if err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		data := notificationCenterData{Rows: rows, UnreadCount: unread}
		switch r.URL.Query().Get("notice") {
		case "read":
			data.Notice = i18n.Translate(language, "notifications.center.notice_read")
		case "read_all":
			data.Notice = i18n.Translate(language, "notifications.center.notice_read_all")
		case "cleared":
			data.Notice = i18n.Translate(language, "notifications.center.notice_cleared")
		}
		data.Error = notificationPageError(language, r.URL.Query().Get("error"))
		view := publicShellTemplateData(data, cfg, r, i18n.Translate(language, "notifications.center.title"), i18n.Translate(language, "notifications.center.description"))
		view["CSRF"] = middleware.CSRFTokenFromContext(r)
		if cookie, err := r.Cookie("csrf_token"); err == nil && view["CSRF"] == "" {
			view["CSRF"] = cookie.Value
		}
		if err := executePageTemplate(w, page, view); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

// AdminNotificationCenter renders one administrator's personal notification history.
func AdminNotificationCenter(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/admin_notifications.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil || !hasAdminBrowserSession(db, r, admin.ID) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			http.NotFound(w, r)
			return
		}
		if templateErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		language := accountLanguage(cfg, r)
		location := i18n.ResolveTimeZone("", middleware.IsTorRequest(r), cfg.Server.Timezone)
		preference := middleware.GetDisplayFormatPreference(r.Context())
		rows, unread, err := loadAdminNotificationCenter(db, admin.ID, language, location, preference.DateFormat, preference.TimeFormat)
		if err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		view := newAdminPageView(cfg, r, admin, i18n.Translate(language, "notifications.center.title"))
		view.Description = i18n.Translate(language, "notifications.center.description")
		view.CurrentPage = "notifications"
		for index := range rows {
			rows[index].ReadPath = fmt.Sprintf("/server/%s/%s/notifications/%d/read", url.PathEscape(view.AdminPath), url.PathEscape(admin.Username), rows[index].ID)
		}
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		data := adminNotificationCenterData{adminPageView: view, Rows: rows, UnreadCount: unread}
		if err := executePageTemplate(w, page, pageTemplateData(data, resolvedBaseURL(r, cfg), cfg)); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

// UserNotificationsAPI serves owner-scoped regular-user notification operations.
func UserNotificationsAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, http.MethodGet)
				return
			}
			unread, err := notificationUnreadFilter(r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_QUERY", "The unread filter must be true or false", nil)
				return
			}
			var records []model.Notification
			query := db.Where("user_id = ? AND (expires_at IS NULL OR expires_at > ?)", user.ID, time.Now().UTC())
			if unread {
				query = query.Where("is_read = ?", false)
			}
			if err := query.Order("created_at DESC, id DESC").Limit(notificationHistoryLimit).Find(&records).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list notifications", nil)
				return
			}
			items := userNotificationItems(records)
			count, err := model.GetUnreadCount(db, user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to count notifications", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"notifications": items, "unread_count": count})
		case "read":
			if r.Method != http.MethodPost && r.Method != http.MethodPatch {
				methodNotAllowed(w, r, "POST, PATCH")
				return
			}
			id, ok := notificationID(r)
			if !ok {
				writeError(w, r, http.StatusNotFound, "NOTIFICATION_NOT_FOUND", "Notification does not exist", nil)
				return
			}
			result := db.Model(&model.Notification{}).Where("id = ? AND user_id = ?", id, user.ID).Updates(map[string]any{"is_read": true, "read_at": time.Now().UTC()})
			if result.Error == nil && result.RowsAffected > 0 {
				model.PublishNotificationStateChanged("user", user.ID)
			}
			writeNotificationMutationResult(w, r, result, "Unable to mark notification as read")
		case "read-all":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			if err := model.MarkAllAsRead(db, user.ID); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to mark notifications as read", nil)
				return
			}
			model.PublishNotificationStateChanged("user", user.ID)
			writeSuccess(w, r, http.StatusOK, map[string]bool{"updated": true})
		case "clear":
			if r.Method != http.MethodDelete {
				methodNotAllowed(w, r, http.MethodDelete)
				return
			}
			if err := db.Unscoped().Where("user_id = ?", user.ID).Delete(&model.Notification{}).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to clear notifications", nil)
				return
			}
			model.PublishNotificationStateChanged("user", user.ID)
			writeSuccess(w, r, http.StatusOK, map[string]bool{"cleared": true})
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Notification route not found", nil)
		}
	}
}

// AdminNotificationsAPI serves owner-scoped administrator notification operations.
func AdminNotificationsAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if chi.URLParam(r, "username") != "" && chi.URLParam(r, "username") != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOTIFICATION_NOT_FOUND", "Notification route not found", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, http.MethodGet)
				return
			}
			unread, err := notificationUnreadFilter(r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_QUERY", "The unread filter must be true or false", nil)
				return
			}
			var records []model.AdminNotification
			query := db.Where("admin_id = ? AND (expires_at IS NULL OR expires_at > ?)", admin.ID, time.Now().UTC())
			if unread {
				query = query.Where("is_read = ?", false)
			}
			if err := query.Order("created_at DESC, id DESC").Limit(notificationHistoryLimit).Find(&records).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list notifications", nil)
				return
			}
			items := adminNotificationItems(records)
			var count int64
			if err := db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ? AND (expires_at IS NULL OR expires_at > ?)", admin.ID, false, time.Now().UTC()).Count(&count).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to count notifications", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"notifications": items, "unread_count": count})
		case "read":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			id, ok := notificationID(r)
			if !ok {
				writeError(w, r, http.StatusNotFound, "NOTIFICATION_NOT_FOUND", "Notification does not exist", nil)
				return
			}
			result := db.Model(&model.AdminNotification{}).Where("id = ? AND admin_id = ?", id, admin.ID).Updates(map[string]any{"is_read": true, "read_at": time.Now().UTC()})
			if result.Error == nil && result.RowsAffected > 0 {
				model.PublishNotificationStateChanged("admin", admin.ID)
			}
			writeNotificationMutationResult(w, r, result, "Unable to mark notification as read")
		case "read-all":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			if err := db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ?", admin.ID, false).Updates(map[string]any{"is_read": true, "read_at": time.Now().UTC()}).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to mark notifications as read", nil)
				return
			}
			model.PublishNotificationStateChanged("admin", admin.ID)
			writeSuccess(w, r, http.StatusOK, map[string]bool{"updated": true})
		case "clear":
			if r.Method != http.MethodDelete {
				methodNotAllowed(w, r, http.MethodDelete)
				return
			}
			if err := db.Unscoped().Where("admin_id = ?", admin.ID).Delete(&model.AdminNotification{}).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to clear notifications", nil)
				return
			}
			model.PublishNotificationStateChanged("admin", admin.ID)
			writeSuccess(w, r, http.StatusOK, map[string]bool{"cleared": true})
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Notification route not found", nil)
		}
	}
}

// UserNotificationWebAction handles no-JavaScript, CSRF-protected user actions.
func UserNotificationWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil || !hasUserBrowserSession(db, r, user.ID) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if err := notificationWebMutation(db, action, notificationIDParam(r), user.ID, 0); err != nil {
			redirectNotificationAction(w, r, cfg, "/users/notifications", err)
			return
		}
		model.PublishNotificationStateChanged("user", user.ID)
		if action == "read" {
			if target := notificationRedirectTarget(r, "/users/notifications"); target != "/users/notifications" {
				http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
				return
			}
		}
		redirectNotificationAction(w, r, cfg, "/users/notifications", nil)
	}
}

// AdminNotificationWebAction handles no-JavaScript, CSRF-protected admin actions.
func AdminNotificationWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil || !hasAdminBrowserSession(db, r, admin.ID) {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			http.NotFound(w, r)
			return
		}
		if err := notificationWebMutation(db, action, notificationIDParam(r), 0, admin.ID); err != nil {
			redirectNotificationAction(w, r, cfg, adminNotificationPath(cfg, admin.Username), err)
			return
		}
		model.PublishNotificationStateChanged("admin", admin.ID)
		if action == "read" {
			if target := notificationRedirectTarget(r, adminNotificationPath(cfg, admin.Username)); target != adminNotificationPath(cfg, admin.Username) {
				http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
				return
			}
		}
		redirectNotificationAction(w, r, cfg, adminNotificationPath(cfg, admin.Username), nil)
	}
}

func notificationWebMutation(db *gorm.DB, action string, id uint, userID, adminID uint) error {
	now := time.Now().UTC()
	if userID > 0 {
		switch action {
		case "read":
			result := db.Model(&model.Notification{}).Where("id = ? AND user_id = ?", id, userID).Updates(map[string]any{"is_read": true, "read_at": now})
			return notificationRowsError(result)
		case "read-all":
			return model.MarkAllAsRead(db, userID)
		case "clear":
			return db.Unscoped().Where("user_id = ?", userID).Delete(&model.Notification{}).Error
		}
	}
	if adminID > 0 {
		switch action {
		case "read":
			result := db.Model(&model.AdminNotification{}).Where("id = ? AND admin_id = ?", id, adminID).Updates(map[string]any{"is_read": true, "read_at": now})
			return notificationRowsError(result)
		case "read-all":
			return db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ?", adminID, false).Updates(map[string]any{"is_read": true, "read_at": now}).Error
		case "clear":
			return db.Unscoped().Where("admin_id = ?", adminID).Delete(&model.AdminNotification{}).Error
		}
	}
	return gorm.ErrRecordNotFound
}

func notificationRowsError(result *gorm.DB) error {
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func writeNotificationMutationResult(w http.ResponseWriter, r *http.Request, result *gorm.DB, message string) {
	if result.Error != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", message, nil)
		return
	}
	if result.RowsAffected == 0 {
		writeError(w, r, http.StatusNotFound, "NOTIFICATION_NOT_FOUND", "Notification does not exist", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]bool{"updated": true})
}

func notificationUnreadFilter(r *http.Request) (bool, error) {
	value := r.URL.Query().Get("unread")
	if value == "" || value == "false" {
		return false, nil
	}
	if value == "true" {
		return true, nil
	}
	return false, fmt.Errorf("invalid unread value")
}

func notificationID(r *http.Request) (uint, bool) {
	value := chi.URLParam(r, "notification_id")
	if value == "" {
		value = chi.URLParam(r, "id")
	}
	id, err := strconv.ParseUint(value, 10, 64)
	return uint(id), err == nil && id > 0
}

func notificationIDParam(r *http.Request) uint {
	id, _ := notificationID(r)
	return id
}

func userNotificationItems(records []model.Notification) []notificationCenterItem {
	items := make([]notificationCenterItem, 0, len(records))
	for _, record := range records {
		items = append(items, notificationCenterItem{ID: record.ID, Type: record.Type, Title: record.Title, Message: record.Message, Severity: record.Severity, Link: safeNotificationLink(record.Link), Read: record.IsRead, CreatedAt: record.CreatedAt.UTC()})
	}
	return items
}

func adminNotificationItems(records []model.AdminNotification) []notificationCenterItem {
	items := make([]notificationCenterItem, 0, len(records))
	for _, record := range records {
		items = append(items, notificationCenterItem{ID: record.ID, Type: record.Type, Title: record.Title, Message: record.Message, Severity: record.Severity, Link: safeNotificationLink(record.Link), Read: record.IsRead, CreatedAt: record.CreatedAt.UTC()})
	}
	return items
}

func loadUserNotificationCenter(db *gorm.DB, userID uint, language string, location *time.Location, dateFormat, timeFormat string) ([]notificationCenterRow, int64, error) {
	var records []model.Notification
	if err := db.Where("user_id = ? AND (expires_at IS NULL OR expires_at > ?)", userID, time.Now().UTC()).Order("created_at DESC, id DESC").Limit(notificationHistoryLimit).Find(&records).Error; err != nil {
		return nil, 0, err
	}
	count, err := model.GetUnreadCount(db, userID)
	if err != nil {
		return nil, 0, err
	}
	rows := make([]notificationCenterRow, 0, len(records))
	for _, record := range records {
		rows = append(rows, notificationCenterRow{ID: record.ID, Type: record.Type, Title: record.Title, Message: record.Message, Severity: record.Severity, Link: safeNotificationLink(record.Link), ReadPath: fmt.Sprintf("/users/notifications/%d/read", record.ID), Read: record.IsRead, CreatedAt: record.CreatedAt.UTC().Format(time.RFC3339), Timestamp: i18n.FormatTimeInZoneWithPreferences(record.CreatedAt, language, location, dateFormat, timeFormat)})
	}
	return rows, count, nil
}

func loadAdminNotificationCenter(db *gorm.DB, adminID uint, language string, location *time.Location, dateFormat, timeFormat string) ([]notificationCenterRow, int64, error) {
	var records []model.AdminNotification
	if err := db.Where("admin_id = ? AND (expires_at IS NULL OR expires_at > ?)", adminID, time.Now().UTC()).Order("created_at DESC, id DESC").Limit(notificationHistoryLimit).Find(&records).Error; err != nil {
		return nil, 0, err
	}
	var count int64
	if err := db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ? AND (expires_at IS NULL OR expires_at > ?)", adminID, false, time.Now().UTC()).Count(&count).Error; err != nil {
		return nil, 0, err
	}
	rows := make([]notificationCenterRow, 0, len(records))
	for _, record := range records {
		rows = append(rows, notificationCenterRow{ID: record.ID, Type: record.Type, Title: record.Title, Message: record.Message, Severity: record.Severity, Link: safeNotificationLink(record.Link), Read: record.IsRead, CreatedAt: record.CreatedAt.UTC().Format(time.RFC3339), Timestamp: i18n.FormatTimeInZoneWithPreferences(record.CreatedAt, language, location, dateFormat, timeFormat)})
	}
	return rows, count, nil
}

func notificationLocation(user *model.User, r *http.Request, serverTimezone ...string) *time.Location {
	userTimezone := ""
	if user != nil {
		userTimezone = user.Timezone
	}
	return i18n.ResolveTimeZone(userTimezone, middleware.IsTorRequest(r), serverTimezone...)
}

func safeNotificationLink(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || strings.Contains(parsed.Path, "..") || path.Clean(parsed.Path) != parsed.Path {
		return ""
	}
	return value
}

func notificationRedirectTarget(r *http.Request, fallback string) string {
	if err := r.ParseForm(); err != nil {
		return fallback
	}
	if target := safeNotificationLink(r.FormValue("return_to")); target != "" {
		return target
	}
	return fallback
}

func hasUserBrowserSession(db *gorm.DB, r *http.Request, userID uint) bool {
	cookie, err := r.Cookie(middleware.UserSessionCookie)
	if err != nil || cookie.Value == "" || userID == 0 {
		return false
	}
	var session model.UserSession
	return db.Where("token_hash = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?", model.HashSessionToken(cookie.Value), userID, time.Now().UTC()).First(&session).Error == nil
}

func hasAdminBrowserSession(db *gorm.DB, r *http.Request, adminID uint) bool {
	cookie, err := r.Cookie(middleware.AdminSessionCookie)
	if err != nil || cookie.Value == "" || adminID == 0 {
		return false
	}
	var session model.AdminSession
	return db.Where("token_hash = ? AND admin_id = ? AND expires_at > ?", model.HashSessionToken(cookie.Value), adminID, time.Now().UTC()).First(&session).Error == nil
}

func redirectNotificationAction(w http.ResponseWriter, r *http.Request, cfg *config.Config, base string, err error) {
	if err != nil {
		code := "failed"
		if err == gorm.ErrRecordNotFound {
			code = "missing"
		}
		http.Redirect(w, r, pagePath(r, cfg, base+"?error="+url.QueryEscape(code)), http.StatusSeeOther)
		return
	}
	notice := "read"
	if strings.HasSuffix(r.URL.Path, "/read-all") {
		notice = "read_all"
	} else if strings.HasSuffix(r.URL.Path, "/clear") {
		notice = "cleared"
	}
	http.Redirect(w, r, pagePath(r, cfg, base+"?notice="+url.QueryEscape(notice)), http.StatusSeeOther)
}

func notificationPageError(language, code string) string {
	switch code {
	case "missing":
		return i18n.Translate(language, "notifications.center.error_missing")
	case "failed":
		return i18n.Translate(language, "notifications.center.error_failed")
	default:
		return ""
	}
}

func adminNotificationPath(cfg *config.Config, username string) string {
	adminPath := "administration"
	if cfg != nil && cfg.Server.AdminPath != "" {
		adminPath = cfg.Server.AdminPath
	}
	return "/server/" + adminPath + "/" + url.PathEscape(username) + "/notifications"
}
