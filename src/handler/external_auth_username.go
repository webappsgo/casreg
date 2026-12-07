package handler

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"html/template"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

const externalPreAuthCookie = "external_pre_auth"

// ExternalUsername completes the browser-only first-login identity mapping step.
func ExternalUsername(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(server.Assets, "external_username.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if templateErr != nil {
			http.Error(w, "External sign-in page unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			methodNotAllowed(w, r, "GET, HEAD, POST")
			return
		}
		if r.Method == http.MethodGet && r.URL.Query().Get("request_id") != "" {
			rawID := r.URL.Query().Get("request_id")
			binding, err := model.GenerateUserToken()
			if err != nil || model.BindExternalAuthBrowser(db, rawID, binding) != nil {
				http.Error(w, "The sign-in request is invalid or expired", http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: externalPreAuthCookie, Value: binding, Path: pagePath(r, cfg, "/server/auth/external"), HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(model.ExternalAuthTransactionTTL), MaxAge: int(model.ExternalAuthTransactionTTL.Seconds())})
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/external/username"), http.StatusSeeOther)
			return
		}
		cookie, err := r.Cookie(externalPreAuthCookie)
		if err != nil {
			http.Error(w, "The sign-in request is invalid or expired", http.StatusBadRequest)
			return
		}
		key, err := externalAuthKey(cfg)
		if err != nil {
			http.Error(w, "External sign-in is unavailable", http.StatusServiceUnavailable)
			return
		}
		transaction, identity, err := model.LoadStagedExternalAuthIdentityByBinding(db, cookie.Value, key)
		if err != nil {
			http.Error(w, "The sign-in request is invalid or expired", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				renderExternalUsername(w, r, cfg, page, identity.Username, "auth.pages.external_username_invalid", http.StatusBadRequest)
				return
			}
			username := model.NormalizePublicName(normalizeExternalUsername(r.FormValue("username")))
			if err := validateExternalUsername(db, identity.AccountType, username); err != nil {
				renderExternalUsername(w, r, cfg, page, username, "auth.pages.external_username_unavailable", http.StatusUnprocessableEntity)
				return
			}
			accountID, err := createExternalAccount(cfg, db, identity, username)
			if err != nil {
				renderExternalUsername(w, r, cfg, page, username, "auth.pages.external_username_create_failed", http.StatusUnprocessableEntity)
				return
			}
			if _, err := model.CompleteExternalAuthTransactionByID(db, transaction.ID, identity.AccountType, accountID); err != nil {
				http.Error(w, "The sign-in request is invalid or expired", http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: externalPreAuthCookie, Value: "", Path: pagePath(r, cfg, "/server/auth/external"), HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
			if transaction.ClientMode == "browser" {
				source := identity.ProviderType + ":" + identity.ProviderName
				hasTOTP, _ := model.HasEnabledTOTP(db, identity.AccountType, accountID)
				hasPasskey, _ := model.HasPasskeys(db, identity.AccountType, accountID)
				if hasTOTP || hasPasskey {
					if err := issuePartialLogin(w, r, cfg, db, identity.AccountType, accountID, source); err != nil {
						http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
						return
					}
					return
				}
				if err := issueBrowserSessionFromSource(w, r, cfg, db, identity.AccountType, accountID, identity.ProviderType, source, identity.SAMLNameID, identity.SAMLSessionIndex); err != nil {
					http.Error(w, "External sign-in could not continue", http.StatusInternalServerError)
					return
				}
				target := "/users"
				if identity.AccountType == "server_admin" {
					target = "/server/" + cfg.Server.AdminPath
				}
				http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
				return
			}
			renderExternalAuthComplete(w, r, cfg, page)
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		candidate := normalizeExternalUsername(identity.Username)
		if validateExternalUsername(db, identity.AccountType, candidate) != nil {
			candidate = suggestExternalUsername(db, identity.AccountType, candidate)
		}
		renderExternalUsername(w, r, cfg, page, candidate, "", http.StatusOK)
	}
}

func renderExternalAuthComplete(w http.ResponseWriter, r *http.Request, cfg *config.Config, page *template.Template) {
	view := newAuthPageView(cfg, r, "auth.pages.external_auth_complete_title", "auth.pages.external_auth_complete_description")
	data := publicShellTemplateData(view, cfg, r, view.Title, view.Description)
	data["Completed"] = true
	var body bytes.Buffer
	if err := executePageTemplate(&body, page, data); err != nil {
		http.Error(w, "External sign-in page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body.Bytes())
}

func renderExternalUsername(w http.ResponseWriter, r *http.Request, cfg *config.Config, page *template.Template, username, message string, status int) {
	view := newAuthPageView(cfg, r, "auth.pages.external_username_title", "auth.pages.external_username_description")
	view.Username = username
	if message != "" {
		view.Error = i18n.Translate(view.Language, message)
	}
	data := publicShellTemplateData(view, cfg, r, view.Title, view.Description)
	var body bytes.Buffer
	if err := executePageTemplate(&body, page, data); err != nil {
		http.Error(w, "External sign-in page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

func validateExternalUsername(db *gorm.DB, accountType, username string) error {
	if !model.PublicNameSyntaxValid(username) || accountType == "user" && model.IsReservedPublicName(username) {
		return gorm.ErrInvalidData
	}
	if accountType == "server_admin" {
		var count int64
		if err := db.Model(&model.ServerAdmin{}).Where("LOWER(username) = ?", strings.ToLower(username)).Count(&count).Error; err != nil || count > 0 {
			return gorm.ErrInvalidData
		}
		for _, reserved := range []string{"settings", "backup", "security", "users", "logs", "metrics", "status", "api", "auth"} {
			if strings.EqualFold(username, reserved) {
				return gorm.ErrInvalidData
			}
		}
		return nil
	}
	var users, organizations int64
	if err := db.Model(&model.User{}).Where("LOWER(username) = ?", strings.ToLower(username)).Count(&users).Error; err != nil {
		return err
	}
	if err := db.Model(&model.Organization{}).Where("LOWER(name) = ?", strings.ToLower(username)).Count(&organizations).Error; err != nil {
		return err
	}
	if users > 0 || organizations > 0 {
		return gorm.ErrInvalidData
	}
	return nil
}

func suggestExternalUsername(db *gorm.DB, accountType, candidate string) string {
	base := model.NormalizePublicName(normalizeExternalUsername(candidate))
	if base == "" {
		base = "account"
	}
	if len(base) > 26 {
		base = base[:26]
	}
	for attempt := 0; attempt < 32; attempt++ {
		suffix, err := rand.Int(rand.Reader, big.NewInt(900000))
		if err != nil {
			break
		}
		value := base + strconv.Itoa(int(suffix.Int64())+100000)
		if validateExternalUsername(db, accountType, value) == nil {
			return value
		}
	}
	for suffix := 1; suffix <= 999999; suffix++ {
		value := base + strconv.Itoa(suffix)
		if validateExternalUsername(db, accountType, value) == nil {
			return value
		}
	}
	return ""
}

func createExternalAccount(cfg *config.Config, db *gorm.DB, identity model.ExternalAuthIdentity, username string) (uint, error) {
	password, err := model.GenerateUserToken()
	if err != nil {
		return 0, err
	}
	groupsJSON, err := json.Marshal(identity.Groups)
	if err != nil {
		return 0, err
	}
	source := identity.ProviderType + ":" + identity.ProviderName
	if identity.AccountType == "server_admin" {
		admin := model.ServerAdmin{Username: username, Email: identity.Email, IsActive: true, IdentitySource: source, ExternalID: identity.ExternalID, ExternalGroups: string(groupsJSON), ExternalLastSync: timePointer(time.Now().UTC())}
		if err := admin.SetPassword(password); err != nil {
			return 0, err
		}
		if err := db.Create(&admin).Error; err != nil {
			return 0, err
		}
		if err := model.LinkExternalIdentity(db, model.ExternalIdentity{ProviderType: identity.ProviderType, ProviderName: identity.ProviderName, ExternalID: identity.ExternalID, AccountType: "server_admin", AccountID: admin.ID, GroupsJSON: string(groupsJSON), SAMLNameID: identity.SAMLNameID, SAMLSessionIndex: identity.SAMLSessionIndex}); err != nil {
			_ = db.Delete(&admin).Error
			return 0, err
		}
		return admin.ID, nil
	}
	if !cfg.Users.Enabled || identity.Email == "" {
		return 0, gorm.ErrInvalidData
	}
	roleName := externalRoleForIdentity(cfg, identity)
	var role model.ServerRole
	if err := db.Where("name = ?", roleName).First(&role).Error; err != nil {
		return 0, err
	}
	user := model.User{Username: username, Email: strings.ToLower(strings.TrimSpace(identity.Email)), Role: roleName, RoleID: role.ID, IsActive: true, EmailVerified: false, Status: "active", IdentitySource: source, ExternalID: identity.ExternalID, ExternalGroups: string(groupsJSON), ExternalLastSync: timePointer(time.Now().UTC())}
	if err := user.SetPassword(password); err != nil {
		return 0, err
	}
	if err := db.Create(&user).Error; err != nil {
		return 0, err
	}
	if err := model.LinkExternalIdentity(db, model.ExternalIdentity{ProviderType: identity.ProviderType, ProviderName: identity.ProviderName, ExternalID: identity.ExternalID, AccountType: "user", AccountID: user.ID, GroupsJSON: string(groupsJSON), SAMLNameID: identity.SAMLNameID, SAMLSessionIndex: identity.SAMLSessionIndex}); err != nil {
		_ = db.Delete(&user).Error
		return 0, err
	}
	return user.ID, nil
}
