package middleware

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const AdminSessionCookie = "admin_session"

type serverAdminContextKey struct{}
type serverAdminActorContextKey struct{}
type onlineAdminContextKey struct{}

type OnlineAdmins struct {
	Count     int
	Usernames []string
}

func AdminAuthenticate(cfg *config.Config, db *gorm.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				cookie, err := r.Cookie(AdminSessionCookie)
				if err == nil && cookie.Value != "" {
					var session model.AdminSession
					now := time.Now().UTC()
					if db.Where("token_hash = ?", model.HashSessionToken(cookie.Value)).First(&session).Error == nil && session.IsValid(now) {
						var admin model.ServerAdmin
						if db.First(&admin, session.AdminID).Error == nil && admin.IsActive && (admin.LockedUntil == nil || !time.Now().Before(*admin.LockedUntil)) {
							_ = db.Model(&model.AdminSession{}).Where("id = ? AND token_hash = ?", session.ID, session.TokenHash).Update("last_active", now).Error
							serveAsAdmin(next, w, r, &admin, cfg, db)
							return
						}
					}
					http.SetCookie(w, expiredAdminCookie(cfg))
				}
				next.ServeHTTP(w, r)
				return
			}
			if admin, scopes, clusterKey, ok := authenticateAdminBearer(r, cfg, db); ok {
				if !tokenAllowsRequest(strings.Split(scopes, ","), r.Method, r.URL.Path, cfg.Server.AdminPath, false) {
					writeInsufficientScope(w, r)
					return
				}
				if clusterKey {
					r = r.WithContext(context.WithValue(r.Context(), serverAdminActorContextKey{}, "cluster_api_key"))
				}
				serveAsAdmin(next, w, r, admin, cfg, db)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func authenticateAdminBearer(r *http.Request, cfg *config.Config, db *gorm.DB) (*model.ServerAdmin, string, bool, bool) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return nil, "", false, false
	}
	if cfg != nil && cfg.Security.OperatorToken != "" && len(parts[1]) == len(cfg.Security.OperatorToken) && subtle.ConstantTimeCompare([]byte(parts[1]), []byte(cfg.Security.OperatorToken)) == 1 {
		primary := activePrimaryAdmin(db)
		if primary == nil {
			return nil, "", false, false
		}
		return primary, model.ScopeGlobal, false, true
	}
	now := time.Now().UTC()
	var apiToken model.ServerAdminAPIToken
	if err := db.Where("token_hash = ? AND is_active = ? AND (expires_at IS NULL OR expires_at > ?)", model.HashToken(parts[1]), true, now).First(&apiToken).Error; err != nil {
		hash, hashErr := model.GetClusterAPIKeyHash(db)
		if hashErr != nil || hash == "" || subtle.ConstantTimeCompare([]byte(hash), []byte(model.HashToken(parts[1]))) != 1 {
			return nil, "", false, false
		}
		primary := activePrimaryAdmin(db)
		if primary == nil {
			return nil, "", false, false
		}
		return primary, model.ScopeGlobal, true, true
	}
	var admin model.ServerAdmin
	if err := db.First(&admin, apiToken.AdminID).Error; err != nil || !admin.IsActive || admin.LockedUntil != nil && now.Before(*admin.LockedUntil) {
		return nil, "", false, false
	}
	if err := db.Model(&apiToken).UpdateColumn("last_used", now).Error; err != nil {
		return nil, "", false, false
	}
	scopes := apiToken.Scopes
	if scopes == "" {
		scopes = model.ScopeGlobal
	}
	return &admin, scopes, false, true
}

func activePrimaryAdmin(db *gorm.DB) *model.ServerAdmin {
	if db == nil {
		return nil
	}
	var primary model.ServerAdmin
	now := time.Now()
	if err := db.Where("is_primary = ? AND is_active = ?", true, true).First(&primary).Error; err != nil || primary.LockedUntil != nil && now.Before(*primary.LockedUntil) {
		return nil
	}
	return &primary
}

func serveAsAdmin(next http.Handler, w http.ResponseWriter, r *http.Request, admin *model.ServerAdmin, cfg *config.Config, db *gorm.DB) {
	ctx := context.WithValue(r.Context(), serverAdminContextKey{}, admin)
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		ctx = withAdminDisplayFormat(ctx, db, admin.ID)
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasPrefix(r.URL.Path, "/api/") {
		ctx = withAdminNotificationSummary(ctx, r, cfg, db, admin)
		ctx = context.WithValue(ctx, onlineAdminContextKey{}, loadOnlineAdmins(db))
	}
	next.ServeHTTP(w, r.WithContext(ctx))
}

func withAdminDisplayFormat(ctx context.Context, db *gorm.DB, adminID uint) context.Context {
	preference := DisplayFormatPreference{DateFormat: "auto", TimeFormat: "auto"}
	if db != nil && adminID != 0 {
		var stored struct {
			DateFormat string
			TimeFormat string
		}
		err := db.Table("server_admin_preferences").Select("date_format", "time_format").Where("admin_id = ?", adminID).Take(&stored).Error
		if err == nil {
			preference.DateFormat, preference.TimeFormat = stored.DateFormat, stored.TimeFormat
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			logrus.WithError(err).Warn("could not load administrator date and time preferences")
		}
	}
	return context.WithValue(ctx, displayFormatContextKey{}, preference)
}

func GetOnlineAdmins(ctx context.Context) (OnlineAdmins, bool) {
	admins, ok := ctx.Value(onlineAdminContextKey{}).(OnlineAdmins)
	return admins, ok
}

func loadOnlineAdmins(db *gorm.DB) OnlineAdmins {
	admins := OnlineAdmins{Usernames: []string{}}
	if db == nil {
		return admins
	}
	now := time.Now().UTC()
	err := db.Model(&model.ServerAdmin{}).
		Distinct("server_admins.username").
		Joins("JOIN admin_sessions ON admin_sessions.admin_id = server_admins.id").
		Where("server_admins.is_active = ?", true).
		Where("server_admins.locked_until IS NULL OR server_admins.locked_until <= ?", now).
		Where("admin_sessions.expires_at > ?", now).
		Order("server_admins.username ASC").
		Pluck("server_admins.username", &admins.Usernames).Error
	if err == nil {
		admins.Count = len(admins.Usernames)
	}
	return admins
}

func withAdminNotificationSummary(ctx context.Context, r *http.Request, cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin) context.Context {
	summary := NotificationSummary{}
	if admin == nil {
		return ctx
	}
	adminPath := "admin"
	if cfg != nil && cfg.Server.AdminPath != "" {
		adminPath = cfg.Server.AdminPath
	}
	summary.CenterPath = fmt.Sprintf("/server/%s/%s/notifications", url.PathEscape(adminPath), url.PathEscape(admin.Username))
	summary.ReadAllPath = summary.CenterPath + "/read-all"
	now := time.Now().UTC()
	if db != nil {
		db.Model(&model.AdminNotification{}).Where("admin_id = ? AND is_read = ? AND (expires_at IS NULL OR expires_at > ?)", admin.ID, false, now).Count(&summary.Count)
		var rows []model.AdminNotification
		db.Where("admin_id = ? AND (expires_at IS NULL OR expires_at > ?)", admin.ID, now).Order("created_at DESC, id DESC").Limit(5).Find(&rows)
		language := "en"
		serverTimezone := "America/New_York"
		if cfg != nil {
			if cfg.I18n.DefaultLanguage != "" {
				language = cfg.I18n.DefaultLanguage
			}
			if cfg.Server.Timezone != "" {
				serverTimezone = cfg.Server.Timezone
			}
		}
		language = i18n.LangFromRequestWithDefault(r, language)
		preference := GetDisplayFormatPreference(ctx)
		for _, row := range rows {
			summary.Notifications = append(summary.Notifications, NotificationSummaryItem{ID: row.ID, Title: row.Title, Message: row.Message, Severity: row.Severity, Link: row.Link, Read: row.IsRead, Timestamp: i18n.FormatTimeForRequestWithPreferences(row.CreatedAt, language, "", false, preference.DateFormat, preference.TimeFormat, serverTimezone)})
		}
	}
	return context.WithValue(ctx, notificationSummaryContextKey{}, summary)
}

func RequireServerAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if GetServerAdminFromContext(r.Context()) == nil {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("WWW-Authenticate", "Bearer")
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED","message":"Authentication required"}}`))
				return
			}
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func GetServerAdminFromContext(ctx context.Context) *model.ServerAdmin {
	admin, _ := ctx.Value(serverAdminContextKey{}).(*model.ServerAdmin)
	return admin
}

// GetServerAdminActorKind identifies the credential behind the authenticated admin request.
func GetServerAdminActorKind(ctx context.Context) string {
	if kind, ok := ctx.Value(serverAdminActorContextKey{}).(string); ok && kind != "" {
		return kind
	}
	return "server_admin"
}

// IsClusterAPIKeyRequest reports whether the authenticated request used the global cluster key.
func IsClusterAPIKeyRequest(ctx context.Context) bool {
	return GetServerAdminActorKind(ctx) == "cluster_api_key"
}

func expiredAdminCookie(cfg *config.Config) *http.Cookie {
	return &http.Cookie{Name: AdminSessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1}
}
