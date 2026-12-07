package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

const adminSecuritySettingsBodyLimit = 32 << 10

var adminPathValuePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type settingsSchema map[string]any

var securitySettingsSchema = settingsSchema{
	"admin_path": "admin_path",
	"rate_limit": settingsSchema{
		"read": rateClassSettingsSchema(), "write": rateClassSettingsSchema(), "health": rateClassSettingsSchema(),
		"global_burst": "limit",
	},
	"cors": settingsSchema{"enabled": "bool", "origins": "origins", "methods": "methods"},
	"csp":  settingsSchema{"enabled": "bool"},
	"hsts": settingsSchema{"enabled": "bool", "max_age": "duration", "include_subdomains": "bool", "preload": "bool"},
	"security": settingsSchema{"account_lockout": settingsSchema{
		"soft_lock_attempts": "attempts", "soft_lock_window": "duration", "soft_lock_duration": "duration",
		"hard_lock_attempts": "attempts", "hard_lock_window": "duration", "hard_lock_duration": "duration",
		"permanent_lock_attempts": "attempts", "permanent_lock_window": "duration",
	}},
	"ip_block": settingsSchema{"enabled": "bool", "escalation": "bool", "first_duration": "duration", "max_duration": "duration"},
}

var rateLimitSettingsSchema = settingsSchema{
	"read": rateClassSettingsSchema(), "write": rateClassSettingsSchema(), "health": rateClassSettingsSchema(),
	"strict": rateClassSettingsSchema(), "auth_failures": settingsSchema{
		"requests": "limit", "window": "window", "prefix_requests": "limit", "global_requests": "limit",
	},
	"file_upload": rateClassSettingsSchema(), "global_burst": "limit",
	"auth": settingsSchema{"login": rateClassSettingsSchema(), "password_reset": rateClassSettingsSchema(), "registration": rateClassSettingsSchema()},
}

func rateClassSettingsSchema() settingsSchema {
	return settingsSchema{"requests": "limit", "window": "window"}
}

// AdminSecuritySettingsAPI exposes only the security page's documented settings.
func AdminSecuritySettingsAPI(cfg *config.Config) http.HandlerFunc {
	return adminSettingsAPI(cfg, securitySettingsSchema, "security")
}

// AdminRateLimitAPI exposes the complete runtime rate-limit configuration.
func AdminRateLimitAPI(cfg *config.Config) http.HandlerFunc {
	return adminSettingsAPI(cfg, rateLimitSettingsSchema, "ratelimit")
}

func adminSettingsAPI(cfg *config.Config, schema settingsSchema, resource string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if cfg == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Security settings are unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			var settings map[string]any
			if resource == "security" {
				settings = securitySettingsView(cfg)
			} else {
				settings = rateLimitSettingsView(cfg)
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": settings})
		case http.MethodPatch:
			patch, err := decodeAdminSettingsPatch(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Settings request is invalid", nil)
				return
			}
			if len(patch) == 0 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one setting is required", nil)
				return
			}
			if field, valid := validateAdminSettingsPatch(patch, schema, ""); !valid {
				if field != "" {
					writeError(w, r, http.StatusBadRequest, "INVALID_FIELD", "Unknown security setting", map[string]any{"field": field})
					return
				}
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "One or more security settings are invalid", nil)
				return
			}
			configPatch := patch
			if resource == "ratelimit" {
				configPatch = map[string]any{"rate_limit": patch}
			}
			if err := config.ApplyAdminSecuritySettings(cfg, configPatch); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Security settings could not be saved", nil)
				return
			}
			var merged map[string]any
			if resource == "security" {
				merged = securitySettingsView(cfg)
			} else {
				merged = rateLimitSettingsView(cfg)
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": merged})
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

func decodeAdminSettingsPatch(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	r.Body = http.MaxBytesReader(w, r.Body, adminSecuritySettingsBodyLimit)
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	var patch map[string]any
	if err := decoder.Decode(&patch); err != nil || patch == nil {
		return nil, errors.New("settings patch must be an object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("settings patch contains trailing data")
	}
	return normalizeSettingsNumbers(patch)
}

func normalizeSettingsNumbers(value any) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("settings patch must be an object")
	}
	result := make(map[string]any, len(object))
	for key, item := range object {
		switch typed := item.(type) {
		case map[string]any:
			nested, err := normalizeSettingsNumbers(typed)
			if err != nil {
				return nil, err
			}
			result[key] = nested
		case json.Number:
			integer, err := typed.Int64()
			if err != nil {
				result[key] = typed
			} else {
				result[key] = integer
			}
		default:
			result[key] = item
		}
	}
	return result, nil
}

func validateAdminSettingsPatch(patch map[string]any, schema settingsSchema, prefix string) (string, bool) {
	for key, value := range patch {
		fullName := key
		if prefix != "" {
			fullName = prefix + "." + key
		}
		typeSpec, exists := schema[key]
		if !exists {
			return fullName, false
		}
		if nestedSchema, nested := typeSpec.(settingsSchema); nested {
			object, ok := value.(map[string]any)
			if !ok {
				return "", false
			}
			if field, valid := validateAdminSettingsPatch(object, nestedSchema, fullName); !valid {
				return field, false
			}
			continue
		}
		if !validAdminSettingValue(typeSpec.(string), value) {
			return "", false
		}
	}
	return "", true
}

func validAdminSettingValue(kind string, value any) bool {
	switch kind {
	case "bool":
		_, ok := value.(bool)
		return ok
	case "limit":
		number, ok := settingsInteger(value)
		return ok && number >= 1 && number <= 1_000_000
	case "attempts":
		number, ok := settingsInteger(value)
		return ok && number >= 1 && number <= 1000
	case "window":
		number, ok := settingsInteger(value)
		return ok && number >= 1 && number <= 86_400
	case "duration":
		text, ok := value.(string)
		if !ok {
			return false
		}
		duration, err := parseAdminSettingDuration(text)
		return err == nil && duration >= time.Second && duration <= 365*24*time.Hour
	case "admin_path":
		text, ok := value.(string)
		return ok && adminPathValuePattern.MatchString(text)
	case "origins":
		values, ok := value.([]any)
		if !ok || len(values) > 128 {
			return false
		}
		for _, item := range values {
			text, valid := item.(string)
			if !valid || len(text) > 512 {
				return false
			}
		}
		return true
	case "methods":
		values, ok := value.([]any)
		if !ok || len(values) == 0 || len(values) > 16 {
			return false
		}
		allowed := map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}
		for _, item := range values {
			text, valid := item.(string)
			if !valid || !allowed[text] {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func parseAdminSettingDuration(value string) (time.Duration, error) {
	text := strings.TrimSpace(value)
	if strings.HasSuffix(text, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(text, "d"), 10, 64)
		if err != nil || days < 1 || days > 365 {
			return 0, errors.New("invalid duration")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(text)
}

func settingsInteger(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	default:
		return 0, false
	}
}

func securitySettingsView(cfg *config.Config) map[string]any {
	corsOrigins := []string{}
	if cfg.Server.WebCORS == "*" {
		corsOrigins = append(corsOrigins, "*")
	} else if cfg.Server.WebCORS != "" {
		corsOrigins = strings.Split(cfg.Server.WebCORS, ",")
	}
	return map[string]any{
		"admin_path": cfg.Server.AdminPath,
		"rate_limit": map[string]any{
			"read": rateClassView(cfg.RateLimit.Read), "write": rateClassView(cfg.RateLimit.Write), "health": rateClassView(cfg.RateLimit.Health),
			"global_burst": cfg.RateLimit.GlobalBurst,
		},
		"cors": map[string]any{"enabled": cfg.Server.WebCORS != "", "origins": corsOrigins, "methods": []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}},
		"csp":  map[string]any{"enabled": cfg.Security.CSPEnabled},
		"hsts": map[string]any{"enabled": cfg.Web.HSTS.Enabled, "max_age": cfg.Security.HSTSMaxAge.String(), "include_subdomains": cfg.Web.HSTS.IncludeSubdomains, "preload": cfg.Web.HSTS.Preload},
		"security": map[string]any{"account_lockout": map[string]any{
			"soft_lock_attempts": cfg.Security.AccountLockout.SoftLockAttempts, "soft_lock_window": cfg.Security.AccountLockout.SoftLockWindow.String(), "soft_lock_duration": cfg.Security.AccountLockout.SoftLockDuration.String(),
			"hard_lock_attempts": cfg.Security.AccountLockout.HardLockAttempts, "hard_lock_window": cfg.Security.AccountLockout.HardLockWindow.String(), "hard_lock_duration": cfg.Security.AccountLockout.HardLockDuration.String(),
			"permanent_lock_attempts": cfg.Security.AccountLockout.PermanentLockAttempts, "permanent_lock_window": cfg.Security.AccountLockout.PermanentLockWindow.String(),
		}},
		"ip_block": map[string]any{"enabled": cfg.Security.IPBlock.Enabled, "escalation": cfg.Security.IPBlock.Escalation, "first_duration": cfg.Security.IPBlock.FirstDuration.String(), "max_duration": cfg.Security.IPBlock.MaxDuration.String()},
	}
}

func rateClassView(value config.RateLimitClassConfig) map[string]any {
	return map[string]any{"requests": value.Requests, "window": int(value.Window / time.Second)}
}

func rateLimitSettingsView(cfg *config.Config) map[string]any {
	return map[string]any{
		"read": rateClassView(cfg.RateLimit.Read), "write": rateClassView(cfg.RateLimit.Write), "health": rateClassView(cfg.RateLimit.Health),
		"strict":        rateClassView(cfg.RateLimit.Strict),
		"auth_failures": map[string]any{"requests": cfg.RateLimit.AuthFailures.Requests, "window": int(cfg.RateLimit.AuthFailures.Window / time.Second), "prefix_requests": cfg.RateLimit.AuthFailures.PrefixRequests, "global_requests": cfg.RateLimit.AuthFailures.GlobalRequests},
		"file_upload":   rateClassView(cfg.RateLimit.FileUpload), "global_burst": cfg.RateLimit.GlobalBurst,
		"auth": map[string]any{"login": rateClassView(cfg.RateLimit.Auth.Login), "password_reset": rateClassView(cfg.RateLimit.Auth.PasswordReset), "registration": rateClassView(cfg.RateLimit.Auth.Registration)},
	}
}
