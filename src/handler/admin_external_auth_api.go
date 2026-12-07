package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

// AdminAuthSettingsAPI exposes non-secret authentication settings and provider
// summaries, and persists password-policy changes.
func AdminAuthSettingsAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			policy := cfg.Security.Password
			writeSuccess(w, r, http.StatusOK, map[string]any{
				"password_policy": map[string]any{
					"min_length": policy.MinLength, "require_uppercase": policy.RequireUppercase,
					"require_lowercase": policy.RequireLowercase, "require_number": policy.RequireNumber,
					"require_special": policy.RequireSpecial, "max_age_days": policy.MaxAgeDays,
					"history_count": policy.HistoryCount,
				},
				"providers": map[string]any{
					"oidc": safeAuthProviders(cfg.Auth.OIDC.Providers),
					"ldap": safeAuthProviders(cfg.Auth.LDAP.Providers),
					"saml": safeAuthProviders(cfg.Auth.SAML.Providers),
				},
			})
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		patchAdminAuthSettings(w, r, cfg)
	}
}

// AdminAuthProvidersAPI manages providers without exposing stored credentials.
func AdminAuthProvidersAPI(cfg *config.Config, family, action string, databases ...*gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		providers, err := authProviderValues(cfg, family)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if action == "create" || action == "update" || action == "delete" {
			if action == "create" && r.Method != http.MethodPost || action == "update" && r.Method != http.MethodPatch || action == "delete" && r.Method != http.MethodDelete {
				w.Header().Set("Allow", map[string]string{"create": http.MethodPost, "update": http.MethodPatch, "delete": http.MethodDelete}[action])
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
				return
			}
			manageAuthProvider(w, r, cfg, family, action, providers, databases...)
			return
		}
		if action == "test" || action == "certificate" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
				return
			}
			if action == "test" {
				testAuthProvider(w, r, cfg, family, databases...)
			} else {
				manageSAMLCertificate(w, r, cfg, databases...)
			}
			return
		}
		if action == "metadata" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
				return
			}
			var db *gorm.DB
			if len(databases) > 0 {
				db = databases[0]
			}
			if strings.ToLower(family) != "saml" || db == nil {
				writeError(w, r, http.StatusServiceUnavailable, "AUTH_PROVIDER_METADATA_UNAVAILABLE", "SAML metadata is not available", nil)
				return
			}
			SAMLMetadata(cfg, db)(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		name := chi.URLParam(r, "provider")
		if action == "list" {
			writeSuccess(w, r, http.StatusOK, map[string]any{"providers": safeAuthProviders(providers)})
			return
		}
		for _, provider := range providers {
			if providerName(provider) == name && name != "" {
				writeSuccess(w, r, http.StatusOK, safeAuthProvider(provider))
				return
			}
		}
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found", nil)
	}
}

func authProviderValues(cfg *config.Config, family string) ([]any, error) {
	switch strings.ToLower(family) {
	case "oidc":
		values := make([]any, len(cfg.Auth.OIDC.Providers))
		for i := range cfg.Auth.OIDC.Providers {
			values[i] = cfg.Auth.OIDC.Providers[i]
		}
		return values, nil
	case "ldap":
		values := make([]any, len(cfg.Auth.LDAP.Providers))
		for i := range cfg.Auth.LDAP.Providers {
			values[i] = cfg.Auth.LDAP.Providers[i]
		}
		return values, nil
	case "saml":
		values := make([]any, len(cfg.Auth.SAML.Providers))
		for i := range cfg.Auth.SAML.Providers {
			values[i] = cfg.Auth.SAML.Providers[i]
		}
		return values, nil
	default:
		return nil, http.ErrNotSupported
	}
}

func providerName(provider any) string {
	data, err := json.Marshal(provider)
	if err != nil {
		return ""
	}
	var value struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(data, &value) != nil {
		return ""
	}
	return value.Name
}

func safeAuthProviders[T any](providers []T) []any {
	safe := make([]any, 0, len(providers))
	for _, provider := range providers {
		safe = append(safe, safeAuthProvider(provider))
	}
	return safe
}

func safeAuthProvider(provider any) any {
	data, err := json.Marshal(provider)
	if err != nil {
		return map[string]any{}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value map[string]any
	if decoder.Decode(&value) != nil {
		return map[string]any{}
	}
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	for _, key := range keys {
		normalized := snakeJSONKey(key)
		if normalized != key {
			value[normalized] = value[key]
			delete(value, key)
		}
	}
	for _, field := range []string{"client_secret", "bind_password", "sp_private_key_pem"} {
		configured := strings.TrimSpace(stringValue(value[field])) != ""
		delete(value, field)
		value[field+"_configured"] = configured
	}
	return value
}

func snakeJSONKey(value string) string {
	runes := []rune(value)
	var result strings.Builder
	for index, current := range runes {
		if unicode.IsUpper(current) {
			if index > 0 && (unicode.IsLower(runes[index-1]) || unicode.IsDigit(runes[index-1]) || index+1 < len(runes) && unicode.IsLower(runes[index+1])) {
				result.WriteByte('_')
			}
			result.WriteRune(unicode.ToLower(current))
		} else {
			result.WriteRune(current)
		}
	}
	return result.String()
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func manageAuthProvider(w http.ResponseWriter, r *http.Request, cfg *config.Config, family, action string, providers []any, databases ...*gorm.DB) {
	name := strings.TrimSpace(chi.URLParam(r, "provider"))
	if action == "delete" {
		if name == "" || !providerListHasName(providers, name) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found", nil)
			return
		}
		if strings.TrimSpace(cfg.ConfigDir) == "" {
			writeError(w, r, http.StatusServiceUnavailable, "CONFIGURATION_UNAVAILABLE", "Authentication configuration cannot be updated", nil)
			return
		}
		revoke := providerRevokeSessionsOnDelete(family, providers, name)
		var db *gorm.DB
		if len(databases) > 0 {
			db = databases[0]
		}
		if revoke && db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SESSION_REVOCATION_UNAVAILABLE", "Provider sessions cannot be revoked", nil)
			return
		}
		if strings.EqualFold(family, "saml") && db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SAML_KEY_STORAGE_UNAVAILABLE", "SAML provider key storage is unavailable", nil)
			return
		}
		if revoke {
			if err := revokeExternalProviderSessions(db, family+":"+name); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SESSION_REVOCATION_FAILED", "Provider sessions could not be revoked", nil)
				return
			}
		}
		if err := config.DeleteAdminAuthProvider(cfg.ConfigDir, family, name); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found", nil)
			} else {
				writeError(w, r, http.StatusUnprocessableEntity, "CONFIGURATION_UPDATE_FAILED", "Authentication provider could not be removed", nil)
			}
			return
		}
		updated := make([]any, 0, len(providers)-1)
		for _, provider := range providers {
			if providerName(provider) != name {
				updated = append(updated, provider)
			}
		}
		setRuntimeAuthProviders(cfg, family, updated)
		if strings.EqualFold(family, "saml") {
			if db == nil {
				writeError(w, r, http.StatusServiceUnavailable, "SAML_KEY_STORAGE_UNAVAILABLE", "SAML provider key storage is unavailable", nil)
				return
			}
			if err := DeleteSAMLProviderService(cfg, db, name); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SAML_KEY_DELETION_FAILED", "SAML provider key could not be removed", nil)
				return
			}
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": name})
		return
	}
	input := map[string]any{}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.UseNumber()
	if err := decoder.Decode(&input); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request body must be a JSON object", nil)
		return
	}
	if input == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request body must be a JSON object", nil)
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request body must contain one JSON object", nil)
		return
	}
	if action == "create" {
		name = strings.TrimSpace(stringValue(input["name"]))
		if !validExternalProviderName(name) {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROVIDER", "A valid provider name is required", nil)
			return
		}
		if providerListHasName(providers, name) {
			writeError(w, r, http.StatusConflict, "PROVIDER_EXISTS", "Authentication provider already exists", nil)
			return
		}
	} else {
		if name == "" || !providerListHasName(providers, name) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found", nil)
			return
		}
		if rawName, exists := input["name"]; exists && rawName != name {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROVIDER", "Provider name cannot be changed", nil)
			return
		}
	}
	if err := validateProviderInput(family, input); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROVIDER", err.Error(), nil)
		return
	}
	values := make([]any, 0, len(providers)+1)
	var result map[string]any
	for _, raw := range providers {
		current := authProviderMap(raw)
		if providerName(raw) == name {
			for key, value := range input {
				if isProviderSecretField(key) && strings.TrimSpace(stringValue(value)) == "" {
					continue
				}
				current[key] = value
			}
			result = current
		}
		values = append(values, current)
	}
	if action == "create" {
		result = authProviderDefaults(family)
		for key, value := range input {
			result[key] = value
		}
		result["name"] = name
		values = append(values, result)
	}
	if err := validateCompleteProvider(family, result); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PROVIDER", err.Error(), nil)
		return
	}
	if strings.EqualFold(family, "saml") && (result["sp_cert_pem"] != nil || result["sp_private_key_pem"] != nil) {
		certificate := stringValue(result["sp_cert_pem"])
		privateKey := stringValue(result["sp_private_key_pem"])
		if certificate == "" || privateKey == "" || validateSAMLPEMKeyPair([]byte(certificate), []byte(privateKey)) != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_CERTIFICATE", "The SAML certificate and private key are invalid or do not match", nil)
			return
		}
	}
	if strings.EqualFold(family, "saml") {
		autoGenerate, _ := result["auto_generate_cert"].(bool)
		certificate, privateKey := stringValue(result["sp_cert_pem"]), stringValue(result["sp_private_key_pem"])
		if autoGenerate {
			if enabled, _ := result["enabled"].(bool); enabled {
				if len(databases) == 0 || databases[0] == nil {
					writeError(w, r, http.StatusServiceUnavailable, "SAML_KEY_STORAGE_UNAVAILABLE", "SAML provider key storage is unavailable", nil)
					return
				}
				key, err := externalAuthKey(cfg)
				if err != nil {
					writeError(w, r, http.StatusServiceUnavailable, "SAML_KEY_STORAGE_UNAVAILABLE", "SAML provider key storage is unavailable", nil)
					return
				}
				if _, _, err := model.GetOrCreateSAMLServiceProviderKeyFromPEM(databases[0], name, key, samlCertExpiryDays(result["cert_expiry_days"]), certificate, privateKey); err != nil {
					writeError(w, r, http.StatusUnprocessableEntity, "SAML_KEY_STORAGE_FAILED", "SAML provider key could not be stored", nil)
					return
				}
			}
			delete(result, "sp_cert_pem")
			delete(result, "sp_private_key_pem")
		}
		if !autoGenerate && (certificate != "" || privateKey != "") && strings.TrimSpace(cfg.ConfigDir) != "" {
			certificatePath, privateKeyPath, err := persistSAMLKeyPair(cfg.ConfigDir, name, []byte(certificate), []byte(privateKey))
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_CERTIFICATE", "The SAML certificate and private key could not be stored", nil)
				return
			}
			delete(result, "sp_cert_pem")
			delete(result, "sp_private_key_pem")
			result["sp_cert_path"], result["sp_key_path"] = certificatePath, privateKeyPath
		}
	}
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		writeError(w, r, http.StatusServiceUnavailable, "CONFIGURATION_UNAVAILABLE", "Authentication configuration cannot be updated", nil)
		return
	}
	if err := config.WriteAdminSecuritySettings(cfg.ConfigDir, map[string]any{"auth": map[string]any{family: map[string]any{"providers": values}}}); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "CONFIGURATION_UPDATE_FAILED", "Authentication provider could not be saved", nil)
		return
	}
	setRuntimeAuthProviders(cfg, family, values)
	if strings.EqualFold(family, "saml") {
		if enabled, _ := result["enabled"].(bool); enabled {
			if len(databases) == 0 || databases[0] == nil {
				writeError(w, r, http.StatusServiceUnavailable, "SAML_KEY_STORAGE_UNAVAILABLE", "SAML provider key storage is unavailable", nil)
				return
			}
			if err := RefreshSAMLProviderService(r.Context(), cfg, databases[0], name); err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "SAML_PROVIDER_UNAVAILABLE", "SAML provider could not be initialized", nil)
				return
			}
		} else if len(databases) > 0 {
			DisableSAMLProviderService(cfg, databases[0], name)
		}
	}
	writeSuccess(w, r, map[bool]int{true: http.StatusCreated, false: http.StatusOK}[action == "create"], safeAuthProvider(result))
}

func samlCertExpiryDays(value any) int {
	switch number := value.(type) {
	case int:
		return number
	case int64:
		return int(number)
	case float64:
		return int(number)
	case json.Number:
		parsed, _ := number.Int64()
		return int(parsed)
	default:
		return 3650
	}
}

func validateProviderInput(family string, provider map[string]any) error {
	for key := range provider {
		if key == "name" || key == "display_name" || key == "enabled" || key == "auto_register" || key == "admin_groups" || key == "role_mapping" || key == "username_resolution" {
			continue
		}
		allowed := map[string]map[string]bool{
			"oidc": {"issuer": true, "client_id": true, "client_secret": true, "scopes": true, "claims_mapping": true, "pkce": true, "use_state": true, "use_nonce": true, "discovery_cache_ttl": true, "clock_skew": true, "token_refresh_interval": true, "rp_initiated_logout": true, "backchannel_logout": true, "revoke_sessions_on_delete": true},
			"ldap": {"server": true, "bind_dn": true, "bind_password": true, "base_dn": true, "user_filter": true, "attributes": true, "tls_mode": true, "tls_verify": true, "connect_timeout": true, "request_timeout": true, "pool": true, "failover_servers": true, "follow_referrals": true, "page_size": true, "nested_groups": true, "bind_failure_backoff": true},
			"saml": {"idp_metadata_url": true, "idp_metadata_xml": true, "sp_entity_id": true, "acs_url": true, "sign_requests": true, "clock_skew": true, "attribute_mapping": true, "nameid_format": true, "auto_generate_cert": true, "sp_cert_path": true, "sp_cert_pem": true, "sp_key_path": true, "sp_private_key_pem": true, "cert_expiry_days": true, "slo_enabled": true, "revoke_sessions_on_delete": true, "idp_slo_url": true, "allow_idp_initiated": true},
		}
		if !allowed[family][key] {
			return fmt.Errorf("unknown %s provider field %q", family, key)
		}
	}
	return nil
}

func authProviderDefaults(family string) map[string]any {
	defaults := map[string]any{"enabled": true, "auto_register": false, "admin_groups": []string{}, "role_mapping": map[string][]string{}, "username_resolution": map[string]any{"mode": "prompt_on_first_login", "allow_custom_on_first_login": true}}
	switch family {
	case "oidc":
		defaults["pkce"], defaults["use_state"], defaults["use_nonce"] = true, true, true
		defaults["discovery_cache_ttl"], defaults["clock_skew"], defaults["token_refresh_interval"] = "1h", "2m", "15m"
		defaults["rp_initiated_logout"], defaults["revoke_sessions_on_delete"] = true, true
	case "ldap":
		defaults["tls_mode"], defaults["tls_verify"] = "starttls", true
		defaults["connect_timeout"], defaults["request_timeout"], defaults["page_size"], defaults["bind_failure_backoff"] = "5s", "10s", 500, "30s"
		defaults["pool"] = map[string]any{"max_conns": 10, "max_idle": 5, "reconnect": true}
	case "saml":
		defaults["sign_requests"], defaults["auto_generate_cert"], defaults["slo_enabled"], defaults["revoke_sessions_on_delete"] = true, true, true, true
		defaults["clock_skew"], defaults["cert_expiry_days"], defaults["nameid_format"] = "2m", 3650, "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	}
	return defaults
}

func validateCompleteProvider(family string, provider map[string]any) error {
	switch family {
	case "oidc":
		issuer := strings.TrimSpace(stringValue(provider["issuer"]))
		parsed, err := url.Parse(issuer)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && !isLoopbackURL(parsed)) {
			return errors.New("OIDC issuer must be an HTTPS URL")
		}
		if strings.TrimSpace(stringValue(provider["client_id"])) == "" || strings.TrimSpace(stringValue(provider["client_secret"])) == "" {
			return errors.New("OIDC client_id and client_secret are required")
		}
	case "ldap":
		server := strings.TrimSpace(stringValue(provider["server"]))
		parsed, err := url.Parse(server)
		mode := strings.ToLower(stringValue(provider["tls_mode"]))
		if err != nil || parsed.Host == "" || (mode == "ldaps" && parsed.Scheme != "ldaps") || (mode == "starttls" && parsed.Scheme != "ldap") || (mode != "ldaps" && mode != "starttls" && mode != "none") {
			return errors.New("LDAP server URL and TLS mode are invalid")
		}
		if strings.TrimSpace(stringValue(provider["base_dn"])) == "" {
			return errors.New("LDAP base_dn is required")
		}
	case "saml":
		if strings.TrimSpace(stringValue(provider["idp_metadata_url"])) == "" && strings.TrimSpace(stringValue(provider["idp_metadata_xml"])) == "" {
			return errors.New("SAML IdP metadata URL or XML is required")
		}
		if rawURL := strings.TrimSpace(stringValue(provider["idp_metadata_url"])); rawURL != "" {
			parsed, err := url.Parse(rawURL)
			if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
				return errors.New("SAML IdP metadata URL must use HTTPS")
			}
		}
	}
	return nil
}

func validExternalProviderName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for index, value := range name {
		if value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || index > 0 && (value == '-' || value == '_' || value == '.') {
			continue
		}
		return false
	}
	return true
}

func isLoopbackURL(parsed *url.URL) bool {
	if parsed == nil || parsed.Scheme != "http" {
		return false
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

func authProviderMap(provider any) map[string]any {
	data, _ := json.Marshal(provider)
	value := map[string]any{}
	_ = json.Unmarshal(data, &value)
	return value
}

func isProviderSecretField(key string) bool {
	return key == "client_secret" || key == "bind_password" || key == "sp_private_key_pem"
}

func setRuntimeAuthProviders(cfg *config.Config, family string, providers []any) {
	data, _ := yaml.Marshal(providers)
	switch family {
	case "oidc":
		_ = yaml.Unmarshal(data, &cfg.Auth.OIDC.Providers)
	case "ldap":
		_ = yaml.Unmarshal(data, &cfg.Auth.LDAP.Providers)
	case "saml":
		_ = yaml.Unmarshal(data, &cfg.Auth.SAML.Providers)
	}
}

func providerListHasName(providers []any, name string) bool {
	for _, provider := range providers {
		if providerName(provider) == name {
			return true
		}
	}
	return false
}

func providerRevokeSessionsOnDelete(family string, providers []any, name string) bool {
	for _, raw := range providers {
		if providerName(raw) != name {
			continue
		}
		value := authProviderMap(raw)
		if enabled, ok := value["revoke_sessions_on_delete"].(bool); ok {
			return enabled
		}
		return family == "oidc" || family == "saml"
	}
	return false
}

func revokeExternalProviderSessions(db *gorm.DB, source string) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("source = ?", source).Delete(&model.AdminSession{}).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		return tx.Model(&model.UserSession{}).Where("source = ? AND revoked_at IS NULL", source).Update("revoked_at", now).Error
	})
}

func testAuthProvider(w http.ResponseWriter, r *http.Request, cfg *config.Config, family string, databases ...*gorm.DB) {
	name := strings.TrimSpace(chi.URLParam(r, "provider"))
	if cfg == nil || !authProviderExists(cfg, family, name) {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	switch strings.ToLower(family) {
	case "oidc":
		for _, provider := range cfg.Auth.OIDC.Providers {
			if provider.Name != name {
				continue
			}
			if _, err := discoverOIDCProvider(ctx, provider); err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_TEST_FAILED", "OIDC discovery failed", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"provider": name, "discovery": "ok"})
			return
		}
	case "ldap":
		for _, provider := range cfg.Auth.LDAP.Providers {
			if provider.Name != name {
				continue
			}
			result, err := testLDAPProvider(ctx, provider)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_TEST_FAILED", "LDAP provider diagnostics failed", result)
				return
			}
			writeSuccess(w, r, http.StatusOK, result)
			return
		}
	case "saml":
		var db *gorm.DB
		if len(databases) > 0 {
			db = databases[0]
		}
		if db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_TEST_UNAVAILABLE", "SAML provider diagnostics require the database", nil)
			return
		}
		for _, provider := range cfg.Auth.SAML.Providers {
			if provider.Name != name {
				continue
			}
			if _, err := samlServiceProvider(ctx, cfg, db, provider, r); err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "PROVIDER_TEST_FAILED", "SAML metadata or SP certificate validation failed", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"provider": name, "metadata": "ok", "sp_certificate": "ok"})
			return
		}
	}
	writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Authentication provider not found", nil)
}

func authProviderExists(cfg *config.Config, family, name string) bool {
	if cfg == nil || name == "" {
		return false
	}
	providers, err := authProviderValues(cfg, family)
	return err == nil && providerListHasName(providers, name)
}

func testLDAPProvider(ctx context.Context, provider config.LDAPProviderConfig) (map[string]any, error) {
	result := map[string]any{"provider": provider.Name, "tls_mode": provider.TLSMode, "bind_result": false, "resolved_groups": []string{}}
	servers := append([]string{provider.Server}, provider.FailoverServers...)
	var lastErr error
	for _, server := range servers {
		parsed, err := url.Parse(server)
		if err != nil || parsed.Host == "" {
			lastErr = errors.New("invalid LDAP server")
			continue
		}
		tlsConfig, err := ldapTLSConfig(provider, server)
		if err != nil {
			lastErr = err
			continue
		}
		connectTimeout := 5 * time.Second
		if duration, parseErr := time.ParseDuration(provider.ConnectTimeout); parseErr == nil && duration > 0 {
			connectTimeout = duration
		}
		requestTimeout := 10 * time.Second
		if duration, parseErr := time.ParseDuration(provider.RequestTimeout); parseErr == nil && duration > 0 {
			requestTimeout = duration
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < connectTimeout {
			connectTimeout = time.Until(deadline)
		}
		conn, dialErr := ldap.DialURL(server, ldap.DialWithTLSConfig(tlsConfig), ldap.DialWithDialer(&net.Dialer{Timeout: connectTimeout}))
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		conn.SetTimeout(requestTimeout)
		if strings.EqualFold(provider.TLSMode, "starttls") {
			if err = conn.StartTLS(tlsConfig); err != nil {
				lastErr = err
				_ = conn.Close()
				continue
			}
		}
		if err = conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
			lastErr = err
			_ = conn.Close()
			continue
		}
		result["bind_result"] = true
		filter := provider.UserFilter
		if filter == "" {
			filter = "(uid=*)"
		} else if strings.Contains(filter, "{username}") {
			filter = strings.ReplaceAll(filter, "{username}", "*")
		}
		search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, int(requestTimeout.Seconds()), false, filter, []string{"*", "+"}, nil)
		entries, searchErr := conn.Search(search)
		if searchErr != nil || len(entries.Entries) != 1 {
			_ = conn.Close()
			if searchErr != nil {
				lastErr = searchErr
			} else {
				lastErr = errors.New("sample user lookup was not unique")
			}
			return result, lastErr
		}
		groupsAttribute := ldapAttribute(provider.Attributes, "groups", "memberOf")
		groups := entries.Entries[0].GetAttributeValues(groupsAttribute)
		if len(groups) == 0 {
			groups, err = ldapGroupDNs(conn, provider, entries.Entries[0].DN, requestTimeout)
		}
		_ = conn.Close()
		if err != nil {
			return result, err
		}
		if len(groups) > 5 {
			groups = groups[:5]
		}
		result["resolved_groups"] = groups
		return result, nil
	}
	return result, lastErr
}

func manageSAMLCertificate(w http.ResponseWriter, r *http.Request, cfg *config.Config, databases ...*gorm.DB) {
	name := strings.TrimSpace(chi.URLParam(r, "provider"))
	index := -1
	for i := range cfg.Auth.SAML.Providers {
		if cfg.Auth.SAML.Providers[i].Name == name {
			index = i
			break
		}
	}
	if index < 0 {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "SAML provider not found", nil)
		return
	}
	if strings.TrimSpace(cfg.ConfigDir) == "" || len(databases) == 0 || databases[0] == nil {
		writeError(w, r, http.StatusServiceUnavailable, "CERTIFICATE_MANAGEMENT_UNAVAILABLE", "SAML certificate storage is unavailable", nil)
		return
	}
	provider := cfg.Auth.SAML.Providers[index]
	mode := ""
	var certificate, privateKey string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Certificate upload is invalid", nil)
			return
		}
		mode = r.FormValue("mode")
		if mode == "upload" {
			certificate, privateKey = readMultipartText(r, "certificate"), readMultipartText(r, "private_key")
		}
	} else {
		var input struct {
			Mode string `json:"mode"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A certificate mode is required", nil)
			return
		}
		mode = input.Mode
	}
	var settings map[string]any
	switch mode {
	case "generate":
		key, err := externalAuthKey(cfg)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "CERTIFICATE_GENERATION_FAILED", "SAML certificate could not be generated", nil)
			return
		}
		certificate, privateKey, err = model.RegenerateSAMLServiceProviderKey(databases[0], name, key, provider.CertExpiryDays)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "CERTIFICATE_GENERATION_FAILED", "SAML certificate could not be generated", nil)
			return
		}
		settings = map[string]any{"name": name, "auto_generate_cert": true, "sp_cert_pem": "", "sp_private_key_pem": "", "sp_cert_path": "", "sp_key_path": ""}
	case "upload":
		if certificate == "" || privateKey == "" || validateSAMLPEMKeyPair([]byte(certificate), []byte(privateKey)) != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_CERTIFICATE", "The SAML certificate and private key are invalid or do not match", nil)
			return
		}
		certificatePath, privateKeyPath, err := persistSAMLKeyPair(cfg.ConfigDir, name, []byte(certificate), []byte(privateKey))
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "CERTIFICATE_STORAGE_FAILED", "SAML certificate could not be stored", nil)
			return
		}
		settings = map[string]any{"name": name, "auto_generate_cert": false, "sp_cert_path": certificatePath, "sp_key_path": privateKeyPath}
	default:
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_CERTIFICATE_MODE", "Mode must be generate or upload", nil)
		return
	}
	if err := config.WriteAdminSecuritySettings(cfg.ConfigDir, map[string]any{"auth": map[string]any{"saml": map[string]any{"providers": []any{settings}}}}); err != nil {
		writeError(w, r, http.StatusInternalServerError, "CERTIFICATE_PERSISTENCE_FAILED", "SAML certificate could not be saved", nil)
		return
	}
	switch mode {
	case "generate":
		cfg.Auth.SAML.Providers[index].AutoGenerateCert = true
		cfg.Auth.SAML.Providers[index].SPCertPEM = ""
		cfg.Auth.SAML.Providers[index].SPPrivateKeyPEM = ""
		cfg.Auth.SAML.Providers[index].SPCertPath = ""
		cfg.Auth.SAML.Providers[index].SPKeyPath = ""
	case "upload":
		cfg.Auth.SAML.Providers[index].AutoGenerateCert = false
		cfg.Auth.SAML.Providers[index].SPCertPEM = ""
		cfg.Auth.SAML.Providers[index].SPPrivateKeyPEM = ""
		cfg.Auth.SAML.Providers[index].SPCertPath = stringValue(settings["sp_cert_path"])
		cfg.Auth.SAML.Providers[index].SPKeyPath = stringValue(settings["sp_key_path"])
	}
	if err := RefreshSAMLProviderService(r.Context(), cfg, databases[0], name); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "SAML_PROVIDER_UNAVAILABLE", "SAML provider could not be initialized", nil)
		return
	}
	_ = privateKey
	writeSuccess(w, r, http.StatusOK, map[string]any{"provider": name, "certificate_pem": certificate, "mode": mode})
}

func persistSAMLKeyPair(configDir, provider string, certificate, privateKey []byte) (string, string, error) {
	if strings.TrimSpace(configDir) == "" || !validSAMLProviderFileName(provider) || len(certificate) == 0 || len(privateKey) == 0 {
		return "", "", errors.New("SAML key material is incomplete")
	}
	directory := filepath.Join(configDir, "saml")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", "", err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", "", errors.New("SAML key directory is not a regular directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return "", "", err
	}
	certificatePath := filepath.Join(directory, provider+"-sp.crt")
	privateKeyPath := filepath.Join(directory, provider+"-sp.key")
	if err := writeSAMLPrivateFile(certificatePath, certificate); err != nil {
		return "", "", err
	}
	if err := writeSAMLPrivateFile(privateKeyPath, privateKey); err != nil {
		return "", "", err
	}
	return certificatePath, privateKeyPath, nil
}

func validSAMLProviderFileName(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", character) {
			return false
		}
	}
	return true
}

func writeSAMLPrivateFile(path string, contents []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".saml-key-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return nil
}

func readMultipartText(r *http.Request, field string) string {
	file, _, err := r.FormFile(field)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return ""
	}
	return string(data)
}

func patchAdminAuthSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	var input struct {
		PasswordPolicy map[string]any `json:"password_policy"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.PasswordPolicy == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A password_policy object is required", nil)
		return
	}
	settings := make(map[string]any, len(input.PasswordPolicy))
	for key, value := range input.PasswordPolicy {
		switch key {
		case "min_length", "require_uppercase", "require_lowercase", "require_number", "require_special", "max_age_days", "history_count":
			settings[key] = value
		default:
			writeError(w, r, http.StatusBadRequest, "UNKNOWN_FIELD", "Unknown password policy field", nil)
			return
		}
	}
	old := cfg.Security.Password
	current := map[string]any{
		"min_length": old.MinLength, "require_uppercase": old.RequireUppercase, "require_lowercase": old.RequireLowercase,
		"require_number": old.RequireNumber, "require_special": old.RequireSpecial, "max_age_days": old.MaxAgeDays, "history_count": old.HistoryCount,
	}
	for key, value := range settings {
		current[key] = value
	}
	encoded, _ := json.Marshal(current)
	var policy struct {
		MinLength        int  `json:"min_length"`
		RequireUppercase bool `json:"require_uppercase"`
		RequireLowercase bool `json:"require_lowercase"`
		RequireNumber    bool `json:"require_number"`
		RequireSpecial   bool `json:"require_special"`
		MaxAgeDays       int  `json:"max_age_days"`
		HistoryCount     int  `json:"history_count"`
	}
	if err := json.Unmarshal(encoded, &policy); err != nil || policy.MinLength < 8 || policy.MinLength > 256 || policy.MaxAgeDays < 0 || policy.MaxAgeDays > 3650 || policy.HistoryCount < 0 || policy.HistoryCount > 24 {
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PASSWORD_POLICY", "Password policy values are invalid", nil)
		return
	}
	if cfg.Compliance.HIPAA || cfg.Compliance.SOC2 || cfg.Compliance.PCIDSS {
		if policy.MinLength < 12 || !policy.RequireUppercase || !policy.RequireNumber || !policy.RequireSpecial || policy.MaxAgeDays < 90 || policy.HistoryCount < 12 {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PASSWORD_POLICY", "Password policy cannot be weaker than the enabled compliance minimums", nil)
			return
		}
	}
	if strings.TrimSpace(cfg.ConfigDir) == "" {
		writeError(w, r, http.StatusServiceUnavailable, "CONFIGURATION_UNAVAILABLE", "Authentication configuration cannot be updated", nil)
		return
	}
	if err := config.WriteAdminSecuritySettings(cfg.ConfigDir, map[string]any{"security": map[string]any{"password": settings}}); err != nil {
		writeError(w, r, http.StatusInternalServerError, "CONFIGURATION_UPDATE_FAILED", "Password policy could not be saved", nil)
		return
	}
	cfg.Security.Password = config.PasswordPolicyConfig{
		MinLength: policy.MinLength, RequireUppercase: policy.RequireUppercase, RequireLowercase: policy.RequireLowercase,
		RequireNumber: policy.RequireNumber, RequireSpecial: policy.RequireSpecial, MaxAgeDays: policy.MaxAgeDays, HistoryCount: policy.HistoryCount,
	}
	updated := cfg.Security.Password
	writeSuccess(w, r, http.StatusOK, map[string]any{"password_policy": map[string]any{
		"min_length": updated.MinLength, "require_uppercase": updated.RequireUppercase, "require_lowercase": updated.RequireLowercase,
		"require_number": updated.RequireNumber, "require_special": updated.RequireSpecial, "max_age_days": updated.MaxAgeDays, "history_count": updated.HistoryCount,
	}})
}
