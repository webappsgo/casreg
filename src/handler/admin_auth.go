package handler

import (
	"html/template"
	"net/http"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

var adminLoginPage = func() *template.Template {
	page, err := parsePublicShellPage(server.Assets, "server_login.tmpl")
	if err != nil {
		panic(err)
	}
	return page
}()

func ServerAdminLogin(cfg *config.Config, db *gorm.DB, exporters ...*metrics.Exporter) http.HandlerFunc {
	return ServerLogin(cfg, db, exporters...)
}

func ServerAdminLogout(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie(middleware.AdminSessionCookie); err == nil && cookie.Value != "" {
			_ = db.Where("token_hash = ?", model.HashSessionToken(cookie.Value)).Delete(&model.AdminSession{}).Error
		}
		if cookie, err := r.Cookie(middleware.UserSessionCookie); err == nil && cookie.Value != "" {
			now := time.Now().UTC()
			freshDB := db.Session(&gorm.Session{NewDB: true, Context: r.Context()})
			_ = freshDB.Model(&model.UserSession{}).Where("token_hash = ? AND revoked_at IS NULL", model.HashSessionToken(cookie.Value)).Update("revoked_at", now).Error
		}
		http.SetCookie(w, &http.Cookie{Name: middleware.AdminSessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
		http.SetCookie(w, &http.Cookie{Name: middleware.UserSessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: -1})
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
	}
}

func validAdminUsername(value string) bool {
	return model.PublicNameSyntaxValid(value) && !model.IsReservedPublicName(value)
}
