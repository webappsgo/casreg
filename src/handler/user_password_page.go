package handler

import (
	"errors"
	"io/fs"
	"net/http"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type userPasswordPageView struct {
	ApplicationName string
	CSRF            string
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	Error           string
	Notice          string
}

// UserPasswordPage renders the authenticated user's password-change form.
func UserPasswordPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "user_password.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if templateErr != nil {
			http.Error(w, "Password page unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := userPasswordPageView{ApplicationName: cfg.Application.Name, CSRF: middleware.CSRFTokenFromContext(r), Language: language, Dir: languageDirection(language), Theme: accountTheme(r, user)}
		view.NextTheme = nextPublicTheme(view.Theme)
		if r.Method == http.MethodPost {
			if r.FormValue("new_password") != r.FormValue("confirm_password") {
				view.Error = "user_account.messages.password_mismatch"
			} else {
				err := model.ChangeUserPasswordWithPolicy(db, user.ID, r.FormValue("current_password"), r.FormValue("new_password"), model.PasswordPolicyFromConfig(cfg))
				if errors.Is(err, model.ErrInvalidCurrentPassword) {
					view.Error = "user_account.messages.current_password_invalid"
				} else if errors.Is(err, model.ErrInvalidNewPassword) {
					view.Error = "user_account.messages.password_policy"
				} else if err != nil {
					view.Error = "user_account.messages.password_change_failed"
				} else {
					setPasswordRevocationHeaders(w)
					view.Notice = "user_account.messages.password_updated"
				}
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, accountPageTranslate(view.Language, "user_account.password.title"), accountPageTranslate(view.Language, "user_account.password.description"))); err != nil {
			http.Error(w, "Password page unavailable", http.StatusInternalServerError)
		}
	}
}

func setPasswordRevocationHeaders(w http.ResponseWriter) {
	setSessionRevocationHeaders(w, true)
}

func setSessionRevocationHeaders(w http.ResponseWriter, clearCookie bool) {
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	if clearCookie {
		http.SetCookie(w, &http.Cookie{Name: middleware.UserSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
}

// ChangePasswordWellKnown redirects to the appropriate password workflow.
func ChangePasswordWellKnown(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		target := "/server/auth/password/forgot"
		if middleware.GetUserFromContext(r.Context()) != nil {
			target = "/users/security/password"
		}
		http.Redirect(w, r, pagePath(r, cfg, target), http.StatusFound)
	}
}
