package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"time"

	legoDNS "github.com/go-acme/lego/v5/providers/dns"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type sslRuntime interface {
	IsAppManaged() bool
	EnsureCertificate(context.Context) error
	RenewCertificate(context.Context) error
	CertificateStatus() (string, time.Time, time.Time, string)
	ValidateDNSProviderConfig(string, map[string]string) error
}

type sslSettingsResponse struct {
	Enabled           bool            `json:"enabled"`
	LetsEncrypt       sslACMEResponse `json:"letsencrypt"`
	Domains           []string        `json:"domains"`
	CertificateSource string          `json:"certificate_source,omitempty"`
	ExpiresAt         string          `json:"expires_at,omitempty"`
	LastAttemptAt     string          `json:"last_attempt_at,omitempty"`
	LastErrorCode     string          `json:"last_error_code,omitempty"`
}

type sslACMEResponse struct {
	Enabled   bool   `json:"enabled"`
	Email     string `json:"email"`
	Challenge string `json:"challenge"`
	Provider  string `json:"provider"`
	Staging   bool   `json:"staging"`
}

type sslPageView struct {
	adminPageView
	Enabled, LetsEncryptEnabled, Staging                                   bool
	Email, Challenge, Provider, Domains                                    string
	CertPath, KeyPath, MinVersion, Source, Expires, LastAttempt, LastError string
	Providers                                                              []string
	ProviderError                                                          string
	CredentialNames                                                        []string
	GenericProvider                                                        bool
}

// AdminSSLPage renders the authenticated server TLS settings page.
func AdminSSLPage(cfg *config.Config, db *gorm.DB, assets fs.FS, runtime sslRuntime) http.HandlerFunc {
	page, parseErr := parseAdminShellPage(assets, "server/template/page/admin_ssl.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if parseErr != nil {
			http.Error(w, "SSL administration page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		provider := r.URL.Query().Get("provider")
		if !validProviderID(provider) {
			provider = cfg.Server.LetsEncrypt.DNSProvider
		}
		language := accountLanguage(cfg, r)
		view := sslPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.shell.ssl_tls")), Enabled: cfg.Server.SSLEnabled,
			LetsEncryptEnabled: cfg.Server.LetsEncrypt.Enabled, Staging: cfg.Server.LetsEncrypt.Staging,
			Email: cfg.Server.LetsEncrypt.Email, Challenge: cfg.Server.LetsEncrypt.Challenge,
			Provider: provider, Domains: strings.Join(cfg.Server.LetsEncrypt.Domains, ", "),
			CertPath: cfg.Server.TLSCertPath, KeyPath: cfg.Server.TLSKeyPath, MinVersion: cfg.Server.TLSMinVersion,
			Providers: legoDNS.GetProviderCodes()}
		view.CredentialNames, view.GenericProvider = providerCredentialNames(provider)
		view.CurrentPage = "ssl"
		view.Description = i18n.Translate(view.Language, "admin.ssl.description")
		if view.Challenge == "" {
			view.Challenge = "http-01"
		}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if noticeKey := map[string]string{"saved": "admin.ssl.notice_saved", "restart": "admin.ssl.notice_restart", "invalid": "admin.ssl.notice_invalid", "failed": "admin.ssl.notice_failed"}[r.URL.Query().Get("notice")]; noticeKey != "" {
			view.Notice = i18n.Translate(view.Language, noticeKey)
		}
		if variable := r.URL.Query().Get("variable"); validEnvName(variable) {
			view.ProviderError = i18n.TranslateFormat(view.Language, "admin.ssl.provider_missing_variable", map[string]string{"variable": variable})
		}
		if runtime != nil {
			view.Source, _, _, view.LastError = runtime.CertificateStatus()
			_, expiry, attempt, lastError := runtime.CertificateStatus()
			view.LastError = lastError
			if !expiry.IsZero() {
				view.Expires = formatTimeForRequest(r, expiry, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)
			}
			if !attempt.IsZero() {
				view.LastAttempt = formatTimeForRequest(r, attempt, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)
			}
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminSSLWebAction handles CSRF-protected no-JavaScript SSL settings updates.
func AdminSSLWebAction(cfg *config.Config, runtime sslRuntime, databases ...*gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var db *gorm.DB
		if len(databases) > 0 {
			db = databases[0]
		}
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
			return
		}
		booleanValues := make(map[string]bool, 4)
		for _, field := range []string{"enabled", "letsencrypt_enabled", "staging", "clear"} {
			value, err := parseFormBool(r, field, false)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			booleanValues[field] = value
		}
		challenge := r.FormValue("challenge")
		minVersion := r.FormValue("min_version")
		email := strings.TrimSpace(r.FormValue("email"))
		provider := strings.ToLower(strings.TrimSpace(r.FormValue("provider")))
		previousProvider := cfg.Server.LetsEncrypt.DNSProvider
		credentialsText := r.FormValue("dns_credentials")
		credentials := cloneDNSCredentials(cfg.Server.LetsEncrypt.DNSCredentials)
		if provider != previousProvider || booleanValues["clear"] {
			credentials = make(map[string]string)
		}
		for name, values := range r.Form {
			if !strings.HasPrefix(name, "dns_credential_") || len(values) == 0 || strings.TrimSpace(values[len(values)-1]) == "" {
				continue
			}
			credentialName := strings.TrimPrefix(name, "dns_credential_")
			if !validEnvName(credentialName) {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
				return
			}
			credentials[credentialName] = values[len(values)-1]
		}
		writeCredentials := provider != previousProvider || booleanValues["clear"] || strings.TrimSpace(credentialsText) != ""
		for name := range r.Form {
			if strings.HasPrefix(name, "dns_credential_") {
				writeCredentials = true
			}
		}
		if writeCredentials {
			admin := middleware.GetServerAdminFromContext(r.Context())
			var current model.ServerAdmin
			if db == nil || admin == nil || db.First(&current, admin.ID).Error != nil || current.CheckPassword(r.FormValue("current_password")) != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
				return
			}
		}
		if writeCredentials {
			if strings.TrimSpace(credentialsText) != "" {
				parsed, err := parseDNSCredentialForm(credentialsText)
				if err != nil {
					http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
					return
				}
				for name, value := range parsed {
					credentials[name] = value
				}
			}
		}
		domains := splitAndNormalizeDomains(r.FormValue("domains"))
		certPath, keyPath := strings.TrimSpace(r.FormValue("cert")), strings.TrimSpace(r.FormValue("key"))
		if !oneOf(challenge, "http-01", "tls-alpn-01", "dns-01") || !oneOf(minVersion, "TLS1.2", "TLS1.3") || (email != "" && !validSSLEmail(email)) || (provider != "" && !validProviderID(provider)) || (certPath == "") != (keyPath == "") {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
			return
		}
		for _, domain := range domains {
			if !validSSLDomain(domain) || strings.HasPrefix(domain, "*.") && challenge != "dns-01" {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
				return
			}
		}
		validateDNS := booleanValues["letsencrypt_enabled"] && challenge == "dns-01" || writeCredentials && provider != ""
		if validateDNS {
			var validationErr error
			if provider == "" || runtime == nil {
				validationErr = errors.New("DNS provider is required")
			} else {
				validationErr = runtime.ValidateDNSProviderConfig(provider, credentials)
			}
			if validationErr != nil {
				location := "/server/" + cfg.Server.AdminPath + "/ssl?notice=invalid"
				if validProviderID(provider) {
					location += "&provider=" + provider
				}
				if variable := missingDNSVariable(validationErr.Error()); variable != "" {
					location += "&variable=" + variable
				}
				http.Redirect(w, r, pagePath(r, cfg, location), http.StatusSeeOther)
				return
			}
		}
		updates := map[string]any{"enabled": booleanValues["enabled"], "cert": certPath, "key": keyPath, "min_version": minVersion,
			"letsencrypt": map[string]any{"enabled": booleanValues["letsencrypt_enabled"], "email": email, "challenge": challenge, "staging": booleanValues["staging"], "dns_provider": provider, "domains": domains}}
		if err := config.WriteSSLSettings(cfg.ConfigDir, cfg.Security.EncryptionKey, updates, credentials, writeCredentials); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=failed"), http.StatusSeeOther)
			return
		}
		cfg.Server.SSLEnabled = updates["enabled"].(bool)
		cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath, cfg.Server.TLSMinVersion = certPath, keyPath, minVersion
		cfg.Server.LetsEncrypt.Enabled = booleanValues["letsencrypt_enabled"]
		cfg.Server.LetsEncrypt.Email, cfg.Server.LetsEncrypt.Challenge = email, challenge
		cfg.Server.LetsEncrypt.Staging, cfg.Server.LetsEncrypt.DNSProvider = booleanValues["staging"], provider
		cfg.Server.LetsEncrypt.DNSCredentials = credentials
		if db != nil && (previousProvider != provider || writeCredentials) {
			if err := model.SetDNSCredentialsValidatedAt(db, nil); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=failed"), http.StatusSeeOther)
				return
			}
		}
		cfg.Server.LetsEncrypt.Domains = domains
		notice := "saved"
		if cfg.Server.SSLEnabled || certPath != "" || minVersion != "TLS1.2" {
			notice = "restart"
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice="+notice), http.StatusSeeOther)
	}
}

func parseDNSCredentialForm(value string) (map[string]string, error) {
	credentials := make(map[string]string)
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, secret, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, "=\x00") || strings.ContainsRune(secret, '\x00') {
			return nil, errors.New("credential entries must use NAME=value format")
		}
		if _, duplicate := credentials[name]; duplicate {
			return nil, errors.New("credential names must be unique")
		}
		credentials[name] = strings.TrimSpace(secret)
	}
	if len(credentials) == 0 {
		return nil, errors.New("at least one credential is required")
	}
	return credentials, nil
}

// AdminSSLWebRenew handles the CSRF-protected browser renewal action.
func AdminSSLWebRenew(cfg *config.Config, db *gorm.DB, runtime sslRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if runtime == nil || !runtime.IsAppManaged() {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=invalid"), http.StatusSeeOther)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		if err := runtime.RenewCertificate(ctx); err != nil {
			recordSSLFailure(cfg, db)
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=failed"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/ssl?notice=saved"), http.StatusSeeOther)
	}
}

func splitAndNormalizeDomains(value string) []string {
	var domains []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(value, ",") {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if domain != "" && !seen[domain] {
			seen[domain] = true
			domains = append(domains, domain)
		}
	}
	return domains
}

func providerCredentialNames(provider string) ([]string, bool) {
	switch provider {
	case "cloudflare":
		return []string{"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"}, false
	case "route53":
		return []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"}, false
	case "digitalocean":
		return []string{"DO_AUTH_TOKEN"}, false
	case "godaddy":
		return []string{"GODADDY_API_KEY", "GODADDY_API_SECRET"}, false
	case "namecheap":
		return []string{"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"}, false
	case "rfc2136", "dnsupdate":
		return []string{"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"}, false
	case "":
		return nil, false
	default:
		return nil, true
	}
}

func cloneDNSCredentials(values map[string]string) map[string]string {
	cloned := make(map[string]string, len(values))
	for name, value := range values {
		cloned[name] = value
	}
	return cloned
}

// AdminSSLAPI reads and updates the redacted administrator TLS resource.
func AdminSSLAPI(cfg *config.Config, db *gorm.DB, runtime sslRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Server configuration is unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			writeSuccess(w, r, http.StatusOK, sslSettings(cfg, runtime))
		case http.MethodPatch:
			previousDNSProvider := cfg.Server.LetsEncrypt.DNSProvider
			updates, status, code, message := decodeSSLSettings(w, r, cfg)
			if status != 0 {
				writeError(w, r, status, code, message, nil)
				return
			}
			if enabled, challenge, provider := mergedDNSSettings(cfg, updates); enabled && challenge == "dns-01" && runtime != nil {
				if err := runtime.ValidateDNSProviderConfig(provider, cfg.Server.LetsEncrypt.DNSCredentials); err != nil {
					variable := missingDNSVariable(err.Error())
					var details any
					if variable != "" {
						details = map[string]string{"variable": variable}
					}
					writeError(w, r, http.StatusUnprocessableEntity, "DNS_PROVIDER_INVALID", "DNS provider configuration is invalid", details)
					return
				}
			}
			restartRequired := false
			persisted := make(map[string]any)
			for key, value := range updates {
				if key == "enabled" {
					restartRequired = value.(bool) != cfg.Server.SSLEnabled
					persisted[key] = value
				}
				if key == "domains" {
					persisted["letsencrypt"] = map[string]any{"domains": value}
				}
			}
			if value, exists := updates["letsencrypt"]; exists {
				merged, _ := persisted["letsencrypt"].(map[string]any)
				if merged == nil {
					merged = make(map[string]any)
				}
				for key, field := range value.(map[string]any) {
					merged[key] = field
				}
				persisted["letsencrypt"] = merged
			}
			if len(persisted) > 0 {
				if err := config.WriteSSLConfig(cfg.ConfigDir, persisted); err != nil {
					writeError(w, r, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "SSL settings could not be saved", nil)
					return
				}
				applySSLSettings(cfg, updates)
			}
			if db != nil && previousDNSProvider != cfg.Server.LetsEncrypt.DNSProvider {
				if err := model.SetDNSCredentialsValidatedAt(db, nil); err != nil {
					writeError(w, r, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "DNS credential validation status could not be cleared", nil)
					return
				}
			}
			statusCode := http.StatusOK
			if restartRequired {
				statusCode = http.StatusAccepted
			}
			writeSuccess(w, r, statusCode, map[string]any{"saved": true, "restart_required": restartRequired, "settings": sslSettings(cfg, runtime)})
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

// AdminSSLRenewalAPI renews only certificates owned by the application.
func AdminSSLRenewalAPI(db *gorm.DB, runtime sslRuntime, configs ...*config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		if runtime == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SSL_UNAVAILABLE", "Certificate management is unavailable", nil)
			return
		}
		if !runtime.IsAppManaged() {
			source, _, _, _ := runtime.CertificateStatus()
			if source == "" {
				source = "no app-managed certificate is configured"
			}
			writeError(w, r, http.StatusConflict, "CERTIFICATE_NOT_APP_MANAGED", "The current certificate is not renewed by the application: "+source, nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		if err := runtime.RenewCertificate(ctx); err != nil {
			var cfg *config.Config
			if len(configs) > 0 {
				cfg = configs[0]
			}
			recordSSLFailure(cfg, db)
			writeError(w, r, http.StatusBadGateway, "RENEWAL_FAILED", "The ACME certificate renewal failed", map[string]string{"error_class": "ACME_ERROR"})
			return
		}
		_, expires, _, _ := runtime.CertificateStatus()
		writeSuccess(w, r, http.StatusOK, map[string]any{"renewed": true, "expires_at": expires.UTC().Format(time.RFC3339)})
	}
}

func sslSettings(cfg *config.Config, runtime sslRuntime) sslSettingsResponse {
	response := sslSettingsResponse{
		Enabled: cfg.Server.SSLEnabled,
		LetsEncrypt: sslACMEResponse{
			Enabled: cfg.Server.LetsEncrypt.Enabled, Email: cfg.Server.LetsEncrypt.Email,
			Challenge: cfg.Server.LetsEncrypt.Challenge, Provider: cfg.Server.LetsEncrypt.DNSProvider, Staging: cfg.Server.LetsEncrypt.Staging,
		},
		Domains: append([]string(nil), cfg.Server.LetsEncrypt.Domains...),
	}
	if len(response.Domains) == 0 {
		response.Domains = config.ValidDomainEntries(os.Getenv("DOMAIN"), config.IsDevelopmentMode(cfg.Server.Mode))
		if len(response.Domains) == 0 {
			if origin, err := url.Parse(cfg.Server.PublicOrigin); err == nil && origin.Hostname() != "" {
				response.Domains = []string{origin.Hostname()}
			} else if cfg.Server.FQDN != "" {
				response.Domains = []string{cfg.Server.FQDN}
			}
		}
	}
	if runtime != nil {
		source, expiry, attempt, lastError := runtime.CertificateStatus()
		response.CertificateSource = source
		response.LastErrorCode = lastError
		if !expiry.IsZero() {
			response.ExpiresAt = expiry.UTC().Format(time.RFC3339)
		}
		if !attempt.IsZero() {
			response.LastAttemptAt = attempt.UTC().Format(time.RFC3339)
		}
	}
	return response
}

func recordSSLFailure(cfg *config.Config, db *gorm.DB) {
	if db == nil || cfg != nil && !cfg.Server.Notifications.SSLRenewalFailed {
		return
	}
	metadata, err := json.Marshal(map[string]string{"event": "ssl_renewal_failed", "error_code": "ACME_ERROR"})
	if err != nil {
		return
	}
	_ = model.CreateSystemAdminNotification(db, model.AdminNotification{
		Type: model.NotificationTypeOperational, Title: "SSL certificate renewal failed",
		Message:  "The application-managed certificate could not be renewed. Review the sanitized server logs.",
		Severity: model.NotificationSeverityError, Category: model.NotificationCategoryAlert,
		Metadata: string(metadata), DeliveryChannels: model.DeliveryChannelInApp,
	})
}

func decodeSSLSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config) (map[string]any, int, string, string) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	var input map[string]json.RawMessage
	if err := decoder.Decode(&input); err != nil {
		return nil, http.StatusBadRequest, "INVALID_BODY", "Request body must be valid JSON"
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, http.StatusBadRequest, "INVALID_BODY", "Request body must contain one JSON object"
	}
	if input == nil {
		return nil, http.StatusBadRequest, "INVALID_BODY", "Request body must be a JSON object"
	}
	updates := make(map[string]any)
	for key, raw := range input {
		switch key {
		case "enabled":
			var value config.Bool
			if err := json.Unmarshal(raw, &value); err != nil {
				return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "enabled must be a boolean"
			}
			updates[key] = bool(value)
		case "domains":
			var domains []string
			if err := json.Unmarshal(raw, &domains); err != nil || len(domains) == 0 || len(domains) > 50 {
				return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "domains must contain between 1 and 50 DNS names"
			}
			seen := map[string]bool{}
			for i, domain := range domains {
				domains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
				if !validSSLDomain(domains[i]) || seen[domains[i]] {
					return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "domains must contain unique valid DNS names"
				}
				seen[domains[i]] = true
			}
			updates[key] = domains
		case "letsencrypt":
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
				return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "letsencrypt must be an object"
			}
			acme := map[string]any{}
			for field, value := range fields {
				switch field {
				case "enabled", "staging":
					var flag config.Bool
					if err := json.Unmarshal(value, &flag); err != nil {
						return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", field + " must be a boolean"
					}
					acme[field] = bool(flag)
				case "email":
					var email string
					if err := json.Unmarshal(value, &email); err != nil || !validSSLEmail(email) {
						return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "letsencrypt.email must be a valid email address"
					}
					acme[field] = strings.TrimSpace(email)
				case "challenge":
					var challenge string
					if err := json.Unmarshal(value, &challenge); err != nil || !oneOf(challenge, "http-01", "tls-alpn-01", "dns-01") {
						return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "letsencrypt.challenge is unsupported"
					}
					acme[field] = challenge
				case "provider":
					var provider string
					if err := json.Unmarshal(value, &provider); err != nil || (provider != "" && !validProviderID(provider)) {
						return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "letsencrypt.provider is invalid"
					}
					acme["dns_provider"] = strings.ToLower(provider)
				default:
					return nil, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown or read-only SSL setting: letsencrypt." + field
				}
			}
			if len(acme) > 0 {
				updates["letsencrypt"] = acme
			}
		default:
			return nil, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown or read-only SSL setting: " + key
		}
	}
	if len(updates) == 0 {
		return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "At least one writable SSL setting is required"
	}
	letsencryptEnabled := cfg.Server.LetsEncrypt.Enabled
	challenge := cfg.Server.LetsEncrypt.Challenge
	provider := cfg.Server.LetsEncrypt.DNSProvider
	email := cfg.Server.LetsEncrypt.Email
	domains := cfg.Server.LetsEncrypt.Domains
	if len(domains) == 0 {
		domains = sslSettings(cfg, nil).Domains
	}
	if value, ok := updates["domains"].([]string); ok {
		domains = value
	}
	if value, ok := updates["letsencrypt"].(map[string]any); ok {
		if flag, exists := value["enabled"].(bool); exists {
			letsencryptEnabled = flag
		}
		if field, exists := value["challenge"].(string); exists {
			challenge = field
		}
		if field, exists := value["dns_provider"].(string); exists {
			provider = field
		}
		if field, exists := value["email"].(string); exists {
			email = field
		}
	}
	if letsencryptEnabled {
		if !validSSLEmail(email) || len(domains) == 0 && len(strings.TrimSpace(os.Getenv("DOMAIN"))) == 0 {
			return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "Let's Encrypt requires a valid contact email and at least one configured domain"
		}
		if challenge == "dns-01" {
			if provider == "" {
				return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "DNS-01 requires a provider"
			}
		} else {
			for _, domain := range domains {
				if strings.HasPrefix(domain, "*.") {
					return nil, http.StatusUnprocessableEntity, "SSL_VALIDATION_FAILED", "wildcard domains require DNS-01"
				}
			}
		}
	}
	return updates, 0, "", ""
}

func applySSLSettings(cfg *config.Config, updates map[string]any) {
	if value, ok := updates["enabled"].(bool); ok {
		cfg.Server.SSLEnabled = value
	}
	if value, ok := updates["domains"].([]string); ok {
		cfg.Server.LetsEncrypt.Domains = append([]string(nil), value...)
	}
	if value, ok := updates["letsencrypt"].(map[string]any); ok {
		if flag, exists := value["enabled"].(bool); exists {
			cfg.Server.LetsEncrypt.Enabled = flag
		}
		if flag, exists := value["staging"].(bool); exists {
			cfg.Server.LetsEncrypt.Staging = flag
		}
		if email, exists := value["email"].(string); exists {
			cfg.Server.LetsEncrypt.Email = email
		}
		if challenge, exists := value["challenge"].(string); exists {
			cfg.Server.LetsEncrypt.Challenge = challenge
		}
		if provider, exists := value["dns_provider"].(string); exists {
			cfg.Server.LetsEncrypt.DNSProvider = provider
		}
	}
}

func mergedDNSSettings(cfg *config.Config, updates map[string]any) (bool, string, string) {
	enabled, challenge, provider := cfg.Server.LetsEncrypt.Enabled, cfg.Server.LetsEncrypt.Challenge, cfg.Server.LetsEncrypt.DNSProvider
	if settings, ok := updates["letsencrypt"].(map[string]any); ok {
		if value, ok := settings["enabled"].(bool); ok {
			enabled = value
		}
		if value, ok := settings["challenge"].(string); ok {
			challenge = value
		}
		if value, ok := settings["dns_provider"].(string); ok {
			provider = value
		}
	}
	return enabled, challenge, provider
}

func validSSLDomain(domain string) bool {
	if domain == "" || strings.HasPrefix(domain, "*.") && net.ParseIP(strings.TrimPrefix(domain, "*.")) != nil || strings.Contains(domain, "..") {
		return false
	}
	host := strings.TrimPrefix(domain, "*.")
	if net.ParseIP(host) != nil || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if !isSSLHostnameChar(char) {
				return false
			}
		}
	}
	return true
}

func validSSLEmail(value string) bool {
	address, err := mail.ParseAddress(strings.TrimSpace(value))
	return err == nil && address.Address == strings.TrimSpace(value) && strings.Contains(address.Address, "@")
}

func validProviderID(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if !isSSLHostnameChar(char) {
			return false
		}
	}
	return true
}

func isSSLHostnameChar(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-'
}

func missingDNSVariable(message string) string {
	for _, field := range strings.FieldsFunc(message, func(r rune) bool {
		return !isSSLEnvNameChar(r)
	}) {
		if validEnvName(field) {
			return field
		}
	}
	return ""
}

func validEnvName(value string) bool {
	return dnsCredentialNamePattern.MatchString(value)
}

func isSSLEnvNameChar(char rune) bool {
	return char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_'
}
