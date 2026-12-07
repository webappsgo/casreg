package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type serverAdminsPageData struct {
	adminPageView
	AdminCount int64
	InviteURL  string
	Invites    []serverInvitePageRow
}

type serverInvitePageRow struct {
	ID      uint
	Expires string
	Uses    string
	Status  string
}

type userInvitesPageData struct {
	adminPageView
	InviteURL string
	Invites   []userInvitePageRow
}

type userInvitePageRow struct {
	ID       uint
	Username string
	Expires  string
	Status   string
}

// ServerAdminsPage shows the signed-in administrator and aggregate account counts.
func ServerAdminsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admins.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if pageErr != nil {
			http.Error(w, "Administrators page unavailable", http.StatusInternalServerError)
			return
		}
		view := serverAdminsPageData{adminPageView: newAdminPageView(cfg, r, admin, "Administrators")}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.CurrentPage = "admins"
		var count int64
		if err := db.Model(&model.ServerAdmin{}).Count(&count).Error; err != nil {
			http.Error(w, "Administrator information unavailable", http.StatusInternalServerError)
			return
		}
		view.AdminCount = count
		w.Header().Set("Cache-Control", "private, no-store")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// ServerAdminInvitesPage lists only the signed-in administrator's invitations.
func ServerAdminInvitesPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_invites.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if pageErr != nil {
			http.Error(w, "Administrator invitations page unavailable", http.StatusInternalServerError)
			return
		}
		view := serverAdminsPageData{adminPageView: newAdminPageView(cfg, r, admin, "Administrator invitations"), Invites: make([]serverInvitePageRow, 0)}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.CurrentPage = "admins"
		var invites []model.Invite
		if err := db.Where("kind = ? AND created_by = ?", model.InviteKindServer, admin.ID).Order("created_at DESC, id DESC").Limit(100).Find(&invites).Error; err != nil {
			http.Error(w, "Invitation information unavailable", http.StatusInternalServerError)
			return
		}
		for _, invite := range invites {
			view.Invites = append(view.Invites, serverInvitePageRow{ID: invite.ID, Expires: inviteExpiryLabel(r, invite.ExpiresAt, accountLanguage(cfg, r), displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone), Uses: fmt.Sprintf("%d / %s", invite.UseCount, inviteUseLimit(invite.MaxUses)), Status: inviteSummary(invite, time.Now().UTC())["status"].(string)})
		}
		if cfg != nil {
			for _, cookie := range r.Cookies() {
				if !strings.HasPrefix(cookie.Name, "invite_reveal_") || cookie.Value != "1" {
					continue
				}
				id, err := strconv.ParseUint(strings.TrimPrefix(cookie.Name, "invite_reveal_"), 10, 64)
				if err != nil {
					continue
				}
				var invite model.Invite
				err = db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND kind = ? AND created_by = ? AND reveal_ciphertext <> ''", id, model.InviteKindServer, admin.ID).First(&invite).Error; err != nil {
						return err
					}
					value, err := openInviteReveal(cfg, invite.RevealCiphertext)
					if err != nil {
						return err
					}
					if err := tx.Model(&invite).Update("reveal_ciphertext", "").Error; err != nil {
						return err
					}
					view.InviteURL = value
					return nil
				})
				http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: "/server/" + view.AdminPath, MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
				if err != nil {
					view.InviteURL = ""
				}
			}
		}
		w.Header().Set("Cache-Control", "private, no-store")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// ServerAdminInviteWebAction issues a one-time invite and redirects to its page.
func ServerAdminInviteWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || cfg.Security.JWTSecret == "" {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid invitation details", http.StatusBadRequest)
			return
		}
		maxUses := 1
		if r.FormValue("max_uses") == "0" {
			maxUses = 0
		} else if r.FormValue("max_uses") != "" {
			parsed, err := strconv.Atoi(r.FormValue("max_uses"))
			if err != nil || parsed < 1 || parsed > 100 {
				http.Error(w, "Invalid invitation details", http.StatusBadRequest)
				return
			}
			maxUses = parsed
		}
		var expires *time.Time
		switch r.FormValue("expires_in") {
		case "", "never":
		case "1h":
			t := time.Now().UTC().Add(time.Hour)
			expires = &t
		case "6h":
			t := time.Now().UTC().Add(6 * time.Hour)
			expires = &t
		case "24h":
			t := time.Now().UTC().Add(24 * time.Hour)
			expires = &t
		case "48h":
			t := time.Now().UTC().Add(48 * time.Hour)
			expires = &t
		case "7d":
			t := time.Now().UTC().Add(7 * 24 * time.Hour)
			expires = &t
		default:
			http.Error(w, "Invalid invitation expiration", http.StatusBadRequest)
			return
		}
		raw, err := newInviteToken()
		if err != nil {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		inviteURL := NewPublicPages(cfg, db, nil).BuildURL(r, "/server/auth/invite/server/"+url.PathEscape(raw))
		if inviteURL == "" {
			http.Error(w, "Invitation URL unavailable", http.StatusServiceUnavailable)
			return
		}
		ciphertext, err := sealInviteReveal(cfg, inviteURL)
		if err != nil {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		invite := model.Invite{Kind: model.InviteKindServer, TokenHash: model.HashToken(raw), RevealCiphertext: ciphertext, MaxUses: maxUses, ExpiresAt: expires, CreatedBy: admin.ID}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&invite).Error; err != nil {
				return err
			}
			return tx.Create(inviteAudit(admin.ID, "server.invite_issued", invite.ID, "Server administrator invitation issued")).Error
		}); err != nil {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		cookieName := fmt.Sprintf("invite_reveal_%d", invite.ID)
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "1", Path: "/server/" + cfg.Server.AdminPath, MaxAge: 120, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/admins"), http.StatusSeeOther)
	}
}

// ServerAdminInviteRevokeWebAction revokes one invite created by the caller.
func ServerAdminInviteRevokeWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64); err != nil {
			http.NotFound(w, r)
			return
		}
		routeCtx := chi.NewRouteContext()
		routeCtx.URLParams.Add("id", chi.URLParam(r, "id"))
		apiRequest := httptest.NewRequest(http.MethodDelete, "/", nil).WithContext(contextWithInviteRoute(r.Context(), routeCtx))
		response := httptest.NewRecorder()
		AdminServerInvitesAPI(db).ServeHTTP(response, apiRequest)
		if response.Code != http.StatusOK {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/admins/invite?notice=invalid"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/admins/invite?notice=revoked"), http.StatusSeeOther)
	}
}

// UserInvitesPage lists username-bound invitations and delivers a new URL once.
func UserInvitesPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/user_invites.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil || !cfg.Users.Enabled {
			http.NotFound(w, r)
			return
		}
		if pageErr != nil {
			http.Error(w, "User invitations page unavailable", http.StatusInternalServerError)
			return
		}
		var invites []model.Invite
		if err := db.Where("kind = ?", model.InviteKindUser).Order("created_at DESC").Limit(100).Find(&invites).Error; err != nil {
			http.Error(w, "Invitation information unavailable", http.StatusInternalServerError)
			return
		}
		view := userInvitesPageData{adminPageView: newAdminPageView(cfg, r, admin, "User invitations"), Invites: make([]userInvitePageRow, 0, len(invites))}
		view.CurrentPage = "users"
		for _, invite := range invites {
			view.Invites = append(view.Invites, userInvitePageRow{ID: invite.ID, Username: invite.Username, Expires: inviteExpiryLabel(r, invite.ExpiresAt, accountLanguage(cfg, r), displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone), Status: inviteSummary(invite, time.Now().UTC())["status"].(string)})
		}
		if cfg.Security.JWTSecret != "" {
			for _, cookie := range r.Cookies() {
				if !strings.HasPrefix(cookie.Name, "invite_reveal_") || cookie.Value != "1" {
					continue
				}
				id, err := strconv.ParseUint(strings.TrimPrefix(cookie.Name, "invite_reveal_"), 10, 64)
				if err != nil {
					continue
				}
				var invite model.Invite
				err = db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND kind = ? AND reveal_ciphertext <> ''", id, model.InviteKindUser).First(&invite).Error; err != nil {
						return err
					}
					value, err := openInviteReveal(cfg, invite.RevealCiphertext)
					if err != nil {
						return err
					}
					if err = tx.Model(&invite).Update("reveal_ciphertext", "").Error; err != nil {
						return err
					}
					view.InviteURL = value
					return nil
				})
				http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: "/server/" + view.AdminPath, MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
				if err != nil {
					view.InviteURL = ""
				}
			}
		}
		w.Header().Set("Cache-Control", "private, no-store")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// UserInviteWebAction creates or revokes username-bound invitations through the shared API contracts.
func UserInviteWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || cfg.Security.JWTSecret == "" {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid invitation details", http.StatusBadRequest)
			return
		}
		var payload []byte
		var id string
		switch action {
		case "create":
			expires := time.Now().UTC().Add(7 * 24 * time.Hour)
			switch r.FormValue("expires_in") {
			case "1h":
				expires = time.Now().UTC().Add(time.Hour)
			case "6h":
				expires = time.Now().UTC().Add(6 * time.Hour)
			case "24h":
				expires = time.Now().UTC().Add(24 * time.Hour)
			case "48h":
				expires = time.Now().UTC().Add(48 * time.Hour)
			case "7d", "":
			default:
				http.Error(w, "Invalid invitation expiration", http.StatusBadRequest)
				return
			}
			encoded, _ := json.Marshal(map[string]any{"username": r.FormValue("username"), "expires_at": expires})
			payload = encoded
		case "revoke":
			id = chi.URLParam(r, "id")
			if id == "" {
				http.NotFound(w, r)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		method := http.MethodPost
		body := bytes.NewReader(payload)
		if action == "revoke" {
			method = http.MethodDelete
			body = bytes.NewReader(nil)
		}
		apiReq := httptest.NewRequest(method, "/", body)
		apiReq.Header.Set("Content-Type", "application/json")
		routeCtx := chi.NewRouteContext()
		if id != "" {
			routeCtx.URLParams.Add("id", id)
		}
		apiReq = apiReq.WithContext(contextWithInviteRoute(r.Context(), routeCtx))
		recorder := httptest.NewRecorder()
		AdminUserInvitesAPI(cfg, db).ServeHTTP(recorder, apiReq)
		if action == "revoke" {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/users/invites"), http.StatusSeeOther)
			return
		}
		if recorder.Code != http.StatusCreated {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/users/invites?notice=invalid"), http.StatusSeeOther)
			return
		}
		var envelope struct {
			Data struct {
				ID   uint   `json:"id"`
				Code string `json:"code"`
			} `json:"data"`
		}
		if json.Unmarshal(recorder.Body.Bytes(), &envelope) != nil || envelope.Data.ID == 0 || envelope.Data.Code == "" {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		inviteURL := NewPublicPages(cfg, db, nil).BuildURL(r, "/server/auth/invite/user/"+url.PathEscape(envelope.Data.Code))
		if inviteURL == "" {
			http.Error(w, "Invitation URL unavailable", http.StatusServiceUnavailable)
			return
		}
		ciphertext, err := sealInviteReveal(cfg, inviteURL)
		if err != nil {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		if err = db.Model(&model.Invite{}).Where("id = ? AND kind = ?", envelope.Data.ID, model.InviteKindUser).Update("reveal_ciphertext", ciphertext).Error; err != nil {
			http.Error(w, "Invitation unavailable", http.StatusInternalServerError)
			return
		}
		cookieName := fmt.Sprintf("invite_reveal_%d", envelope.Data.ID)
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "1", Path: "/server/" + cfg.Server.AdminPath, MaxAge: 120, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/users/invites"), http.StatusSeeOther)
	}
}

type inviteAcceptanceData struct {
	publicPageData
	Kind          string
	Token         string
	FixedUsername string
	Valid         bool
}

// InviteAcceptancePage renders and handles the CSRF-protected confirmation form.
func InviteAcceptancePage(cfg *config.Config, db *gorm.DB, assets fs.FS, kind string) http.HandlerFunc {
	page, pageErr := parsePublicPageTemplate(assets, "server/template/page/auth_invite.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if kind != model.InviteKindServer && kind != model.InviteKindUser {
			http.NotFound(w, r)
			return
		}
		if pageErr != nil {
			http.Error(w, "Invitation page unavailable", http.StatusInternalServerError)
			return
		}
		token := chi.URLParam(r, "token")
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		view := inviteAcceptanceData{publicPageData: newAuthPageView(cfg, r, "auth.pages.invite_title", "auth.pages.invite_description"), Kind: kind, Token: token}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.NotFound(w, r)
				return
			}
			payload := map[string]string{"username": r.FormValue("username"), "email": r.FormValue("email"), "password": r.FormValue("password")}
			if kind == model.InviteKindUser {
				payload = map[string]string{"email": r.FormValue("email"), "password": r.FormValue("password")}
			}
			body, _ := json.Marshal(payload)
			apiReq := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
			apiReq.Header.Set("Content-Type", "application/json")
			routeCtx := chi.NewRouteContext()
			routeCtx.URLParams.Add("token", token)
			apiReq = apiReq.WithContext(contextWithInviteRoute(r.Context(), routeCtx))
			recorder := httptest.NewRecorder()
			if kind == model.InviteKindServer {
				ServerInviteAPI(cfg, db).ServeHTTP(recorder, apiReq)
			} else {
				UserInviteAPI(cfg, db).ServeHTTP(recorder, apiReq)
			}
			if recorder.Code == http.StatusCreated {
				http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login?invite=accepted"), http.StatusSeeOther)
				return
			}
			http.NotFound(w, r)
			return
		}
		invite, ok := validInviteByToken(db, kind, token, time.Now().UTC())
		if !ok {
			http.NotFound(w, r)
			return
		}
		view.Valid = true
		view.FixedUsername = invite.Username
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description)); err != nil {
			http.Error(w, "Invitation page unavailable", http.StatusInternalServerError)
			return
		}
	}
}

func inviteExpiryLabel(r *http.Request, expiry *time.Time, language, timezone string, tor bool, serverTimezone ...string) string {
	if expiry == nil {
		return "Never"
	}
	return formatTimeForRequest(r, *expiry, language, timezone, tor, serverTimezone...)
}
func inviteUseLimit(max int) string {
	if max == 0 {
		return "unlimited"
	}
	return strconv.Itoa(max)
}

// contextWithInviteRoute adds the token parameter for the shared API completion handler.
func contextWithInviteRoute(ctx context.Context, routeCtx *chi.Context) context.Context {
	return context.WithValue(ctx, chi.RouteCtxKey, routeCtx)
}

func sealInviteReveal(cfg *config.Config, value string) (string, error) {
	aead, err := adminTokenRevealAEAD(cfg)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(value), []byte("invite-reveal-v1"))), nil
}

func openInviteReveal(cfg *config.Config, value string) (string, error) {
	aead, err := adminTokenRevealAEAD(cfg)
	if err != nil {
		return "", err
	}
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", http.ErrNoCookie
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte("invite-reveal-v1"))
	return string(plaintext), err
}
