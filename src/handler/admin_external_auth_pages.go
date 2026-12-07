package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
)

type externalAuthPageData struct {
	adminPageView
	Family    string
	New       bool
	Provider  map[string]any
	Providers []map[string]any
	Fields    []externalAuthField
}

type externalAuthField struct {
	Name, Label, Value, Type string
	Secret                   bool
}

var externalAuthFieldNames = map[string][]string{
	"oidc": {"display_name", "enabled", "issuer", "client_id", "client_secret", "scopes", "auto_register", "admin_groups", "pkce", "use_state", "use_nonce", "claims_mapping", "role_mapping", "username_resolution", "discovery_cache_ttl", "clock_skew", "token_refresh_interval", "rp_initiated_logout", "backchannel_logout", "revoke_sessions_on_delete"},
	"ldap": {"display_name", "enabled", "server", "bind_dn", "bind_password", "base_dn", "user_filter", "tls_mode", "tls_verify", "auto_register", "admin_groups", "attributes", "role_mapping", "username_resolution", "connect_timeout", "request_timeout", "pool", "failover_servers", "follow_referrals", "page_size", "nested_groups", "bind_failure_backoff"},
	"saml": {"display_name", "enabled", "idp_metadata_url", "idp_metadata_xml", "sp_entity_id", "acs_url", "sign_requests", "auto_register", "admin_groups", "attribute_mapping", "role_mapping", "username_resolution", "nameid_format", "slo_enabled", "idp_slo_url", "allow_idp_initiated", "clock_skew", "auto_generate_cert", "cert_expiry_days"},
}

// AdminExternalAuthPage renders an authenticated provider list, create form, or editor.
// Mount action as "list", "new", or "detail" for GET routes.
func AdminExternalAuthPage(cfg *config.Config, db *gorm.DB, assets fs.FS, family, action string) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_external_auth.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "External authentication administration is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "External authentication page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		family = strings.ToLower(family)
		if _, ok := externalAuthFieldNames[family]; !ok {
			http.NotFound(w, r)
			return
		}
		lang := accountLanguage(cfg, r)
		view := externalAuthPageData{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(lang, "admin.external_auth.title")), Family: family, New: action == "new", Providers: []map[string]any{}}
		view.CurrentPage = "external-auth"
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		var raw []any
		switch family {
		case "oidc":
			for _, p := range cfg.Auth.OIDC.Providers {
				raw = append(raw, p)
			}
		case "ldap":
			for _, p := range cfg.Auth.LDAP.Providers {
				raw = append(raw, p)
			}
		case "saml":
			for _, p := range cfg.Auth.SAML.Providers {
				raw = append(raw, p)
			}
		}
		for _, provider := range safeAuthProviders(raw) {
			if p, ok := provider.(map[string]any); ok {
				view.Providers = append(view.Providers, p)
			}
		}
		if action == "detail" {
			name := chi.URLParam(r, "provider")
			for _, p := range view.Providers {
				if p["name"] == name {
					view.Provider = p
					break
				}
			}
			if view.Provider == nil {
				http.NotFound(w, r)
				return
			}
		}
		if action == "new" {
			view.Provider = map[string]any{"enabled": false, "auto_register": false}
		}
		if action != "list" {
			for _, name := range externalAuthFieldNames[family] {
				value := view.Provider[name]
				text := ""
				if value != nil {
					if encoded, err := json.Marshal(value); err == nil {
						text = strings.Trim(string(encoded), "\"")
					}
				}
				secret := name == "client_secret" || name == "bind_password"
				if secret {
					text = ""
				}
				fieldType := "text"
				if name == "enabled" || name == "auto_register" || name == "tls_verify" || name == "pkce" || name == "use_state" || name == "use_nonce" || name == "sign_requests" || name == "slo_enabled" || name == "rp_initiated_logout" || name == "backchannel_logout" || name == "follow_referrals" || name == "nested_groups" || name == "allow_idp_initiated" || name == "auto_generate_cert" {
					fieldType = "checkbox"
				}
				if name == "page_size" || name == "cert_expiry_days" {
					fieldType = "number"
				}
				view.Fields = append(view.Fields, externalAuthField{Name: name, Label: i18n.Translate(lang, "admin.external_auth.field."+name), Value: text, Secret: secret, Type: fieldType})
			}
		}
		if notice := r.URL.Query().Get("notice"); notice != "" {
			view.Notice = i18n.Translate(lang, "admin.external_auth.notice."+notice)
		}
		if code := r.URL.Query().Get("error"); code != "" {
			view.Error = i18n.Translate(lang, "admin.external_auth.error."+code)
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminExternalAuthWebAction handles provider mutations from the authenticated admin session.
// Actions are create, update, enabled, remove, test, certificate, or metadata.
func AdminExternalAuthWebAction(cfg *config.Config, db *gorm.DB, action, family string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if action == "metadata" && r.Method == http.MethodGet {
			name := chi.URLParam(r, "provider")
			metadata := callExternalAuthAPI(AdminAuthProvidersAPI(cfg, "saml", "metadata", db), r, http.MethodGet, name, nil)
			if metadata.Code != http.StatusOK {
				http.Error(w, "SAML metadata is unavailable", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"-metadata.xml\"")
			w.Header().Set("Cache-Control", "private, no-store")
			w.WriteHeader(metadata.Code)
			_, _ = w.Write(metadata.Body.Bytes())
			return
		}
		if action == "metadata" {
			w.Header().Set("Allow", "GET")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := chi.URLParam(r, "provider")
		base := pagePath(r, cfg, "/server/"+url.PathEscape(adminPathValue(r, cfg))+"/security/auth/"+url.PathEscape(family))
		if action == "create" {
			base += "/new"
		} else if name != "" {
			base += "/" + url.PathEscape(name)
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, base+"?error=invalid", http.StatusSeeOther)
			return
		}
		input := map[string]any{}
		if action == "update" || action == "create" {
			for _, key := range externalAuthFieldNames[family] {
				if key == "enabled" || key == "auto_register" || key == "tls_verify" || key == "pkce" || key == "use_state" || key == "use_nonce" || key == "sign_requests" || key == "slo_enabled" || key == "rp_initiated_logout" || key == "backchannel_logout" || key == "follow_referrals" || key == "nested_groups" || key == "allow_idp_initiated" || key == "auto_generate_cert" {
					input[key] = r.FormValue(key) == "1" || r.FormValue(key) == "on"
					continue
				}
				value := strings.TrimSpace(r.FormValue(key))
				if value == "" {
					continue
				}
				if key == "admin_groups" || key == "scopes" {
					parts := strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == ',' })
					clean := make([]string, 0, len(parts))
					for _, part := range parts {
						if part = strings.TrimSpace(part); part != "" {
							clean = append(clean, part)
						}
					}
					input[key] = clean
					continue
				}
				if key == "role_mapping" || key == "claims_mapping" || key == "attributes" || key == "attribute_mapping" || key == "username_resolution" || key == "pool" {
					var parsed any
					if json.Unmarshal([]byte(value), &parsed) != nil {
						http.Redirect(w, r, base+"?error=invalid", http.StatusSeeOther)
						return
					}
					input[key] = parsed
					continue
				}
				if key == "failover_servers" {
					parts := strings.FieldsFunc(value, func(r rune) bool { return r == '\n' || r == ',' })
					clean := make([]string, 0, len(parts))
					for _, part := range parts {
						if part = strings.TrimSpace(part); part != "" {
							clean = append(clean, part)
						}
					}
					input[key] = clean
					continue
				}
				input[key] = value
			}
			if action == "create" {
				input["name"] = strings.TrimSpace(r.FormValue("name"))
			}
		}
		var method, apiAction string
		switch action {
		case "create":
			method, apiAction = http.MethodPost, "create"
		case "update", "enabled":
			method, apiAction = http.MethodPatch, "update"
		case "remove":
			method, apiAction = http.MethodDelete, "delete"
		case "test":
			method, apiAction = http.MethodPost, "test"
		case "certificate":
			method, apiAction = http.MethodPost, "certificate"
		default:
			http.NotFound(w, r)
			return
		}
		if action == "remove" && r.FormValue("confirm") != name {
			http.Redirect(w, r, base+"?error=confirm", http.StatusSeeOther)
			return
		}
		if action == "enabled" {
			input = map[string]any{"enabled": r.FormValue("enabled") == "1"}
		}
		if action == "certificate" {
			if r.FormValue("mode") == "upload" {
				response := callExternalAuthCertificate(AdminAuthProvidersAPI(cfg, family, "certificate", db), r, name)
				if response.Code < 200 || response.Code >= 300 {
					http.Redirect(w, r, base+"?error=action", http.StatusSeeOther)
					return
				}
				http.Redirect(w, r, base+"?notice=certificate-upload", http.StatusSeeOther)
				return
			}
			if r.FormValue("mode") != "generate" {
				http.Redirect(w, r, base+"?error=invalid", http.StatusSeeOther)
				return
			}
			input = map[string]any{"mode": "generate"}
		}
		apiHandler := AdminAuthProvidersAPI(cfg, family, apiAction, db)
		response := callExternalAuthAPI(apiHandler, r, method, name, input)
		if response.Code < 200 || response.Code >= 300 {
			http.Redirect(w, r, base+"?error=action", http.StatusSeeOther)
			return
		}
		_ = admin
		http.Redirect(w, r, base+"?notice="+url.QueryEscape(action), http.StatusSeeOther)
	}
}

func callExternalAuthAPI(handler http.HandlerFunc, source *http.Request, method, name string, input map[string]any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(input)
	r := source.Clone(source.Context())
	r.Method = method
	r.Body = http.NoBody
	if method == http.MethodPost || method == http.MethodPatch {
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
	}
	chiContext := chi.NewRouteContext()
	chiContext.URLParams.Add("provider", name)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, chiContext))
	response := httptest.NewRecorder()
	handler(response, r)
	return response
}

func callExternalAuthCertificate(handler http.HandlerFunc, source *http.Request, name string) *httptest.ResponseRecorder {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("mode", "upload")
	for _, field := range []string{"certificate", "private_key"} {
		file, _, err := source.FormFile(field)
		if err != nil {
			_ = writer.Close()
			return httptest.NewRecorder()
		}
		part, err := writer.CreateFormFile(field, field+".pem")
		if err == nil {
			_, err = io.Copy(part, io.LimitReader(file, 1<<20+1))
		}
		_ = file.Close()
		if err != nil {
			_ = writer.Close()
			return httptest.NewRecorder()
		}
	}
	_ = writer.Close()
	r := source.Clone(source.Context())
	r.Method = http.MethodPost
	r.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	r.ContentLength = int64(body.Len())
	r.Header.Set("Content-Type", writer.FormDataContentType())
	chiContext := chi.NewRouteContext()
	chiContext.URLParams.Add("provider", name)
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, chiContext))
	response := httptest.NewRecorder()
	handler(response, r)
	return response
}
