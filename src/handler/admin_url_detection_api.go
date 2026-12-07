package handler

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// AdminURLDetectionSettingsAPI reads or updates the documented URL settings.
func AdminURLDetectionSettingsAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if cfg == nil || db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "URL_SETTINGS_UNAVAILABLE", "URL settings are unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			settings, err := urlDetectionSettingsView(cfg, db)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "URL_SETTINGS_UNAVAILABLE", "URL settings are unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": settings})
		case http.MethodPatch:
			patch, err := decodeAdminSettingsPatch(w, r)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "URL settings request is invalid", nil)
				return
			}
			if len(patch) == 0 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one setting is required", nil)
				return
			}
			updates, changed, field, valid := validateURLDetectionSettingsPatch(cfg, patch)
			if !valid {
				if field != "" {
					if strings.HasPrefix(field, "invalid:") {
						writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "URL setting is invalid", map[string]any{"field": strings.TrimPrefix(field, "invalid:")})
						return
					}
					writeError(w, r, http.StatusBadRequest, "INVALID_FIELD", "Unknown or read-only URL setting", map[string]any{"field": field})
					return
				}
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "One or more URL settings are invalid", nil)
				return
			}
			if err := config.WriteURLDetectionSettings(cfg.ConfigDir, updates); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "URL settings could not be saved", nil)
				return
			}
			applyURLDetectionSettings(cfg, updates)
			admin := middleware.GetServerAdminFromContext(r.Context())
			audit := model.AuditLog{
				ActorKind: "server_admin", ActorID: admin.ID, Action: "config.updated", EntityType: model.AuditEntityConfig,
				EntityName: strings.Join(changed, ","), Description: "URL detection settings updated: " + strings.Join(changed, ","),
				IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path,
				Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration,
			}
			if err := db.Create(&audit).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "URL settings were saved but the audit event could not be recorded", nil)
				return
			}
			settings, err := urlDetectionSettingsView(cfg, db)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "URL_SETTINGS_UNAVAILABLE", "URL settings are unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": settings})
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

func urlDetectionSettingsView(cfg *config.Config, db *gorm.DB) (map[string]any, error) {
	if cfg == nil || db == nil {
		return nil, fmt.Errorf("configuration and database are required")
	}
	configured := configuredPublicDomains(strings.TrimSpace(os.Getenv("DOMAIN")), isDevelopmentConfig(cfg))
	domains := append([]string(nil), configured...)
	var learned []model.LearnedOrigin
	if cfg.Server.URLDetection.Learning {
		var err error
		learned, err = model.ReadLearnedOrigins(db, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		for _, origin := range learned {
			domains = appendDomainOnce(domains, origin.Host)
		}
	}
	wildcard := inferredDomainWildcard(domains)
	if len(configured) <= 1 && cfg.Server.URLDetection.Learning {
		cutoff := time.Now().UTC().Add(-cfg.Server.URLDetection.SampleWindow).Unix()
		samples := make([]string, 0, len(learned))
		for _, origin := range learned {
			if origin.ObservedAt >= cutoff {
				samples = appendDomainOnce(samples, origin.Host)
			}
		}
		if len(configured) == 1 {
			samples = appendDomainOnce(samples, configured[0])
		}
		wildcard = inferredDomainWildcardWithMinimum(samples, cfg.Server.URLDetection.MinSamples)
	}
	urlSettings := cfg.Server.URLDetection
	return map[string]any{
		"url_detection": map[string]any{
			"learning": urlSettings.Learning, "min_samples": urlSettings.MinSamples,
			"sample_window": urlSettings.SampleWindow.String(), "log_changes": urlSettings.LogChanges,
			"live_reload": urlSettings.LiveReload,
		},
		"public_origin":     cfg.Server.PublicOrigin,
		"detected_domains":  domains,
		"inferred_wildcard": wildcard,
	}, nil
}

func validateURLDetectionSettingsPatch(cfg *config.Config, patch map[string]any) (map[string]any, []string, string, bool) {
	updates := make(map[string]any, 2)
	changed := make([]string, 0, 6)
	for key, value := range patch {
		switch key {
		case "url_detection":
			values, ok := value.(map[string]any)
			if !ok || len(values) == 0 {
				return nil, nil, "", false
			}
			allowed := map[string]bool{"learning": true, "min_samples": true, "sample_window": true, "log_changes": true, "live_reload": true}
			for field, item := range values {
				if !allowed[field] {
					return nil, nil, "server.url_detection." + field, false
				}
				switch field {
				case "learning", "log_changes", "live_reload":
					if _, ok := item.(bool); !ok {
						return nil, nil, "invalid:server.url_detection." + field, false
					}
				case "min_samples":
					number, ok := settingsInteger(item)
					if !ok || number < 1 || number > 10000 {
						return nil, nil, "invalid:server.url_detection." + field, false
					}
				case "sample_window":
					text, ok := item.(string)
					duration, err := time.ParseDuration(text)
					if !ok || err != nil || duration <= 0 {
						return nil, nil, "invalid:server.url_detection." + field, false
					}
				}
				changed = append(changed, "server.url_detection."+field)
			}
			updates[key] = values
		case "public_origin":
			origin, ok := value.(string)
			if !ok {
				return nil, nil, "invalid:server.public_origin", false
			}
			origin = strings.TrimSpace(origin)
			if origin != "" {
				normalized, err := config.NormalizePublicOrigin(origin, isDevelopmentConfig(cfg))
				if err != nil {
					return nil, nil, "invalid:server.public_origin", false
				}
				origin = normalized
			}
			updates[key] = origin
			changed = append(changed, "server.public_origin")
		default:
			return nil, nil, "server." + key, false
		}
	}
	sort.Strings(changed)
	return updates, changed, "", len(changed) > 0
}

func applyURLDetectionSettings(cfg *config.Config, updates map[string]any) {
	if raw, ok := updates["url_detection"].(map[string]any); ok {
		settings := &cfg.Server.URLDetection
		if value, ok := raw["learning"].(bool); ok {
			settings.Learning = value
		}
		if value, ok := raw["min_samples"]; ok {
			if number, valid := settingsInteger(value); valid {
				settings.MinSamples = int(number)
			}
		}
		if value, ok := raw["sample_window"].(string); ok {
			settings.SampleWindow, _ = time.ParseDuration(value)
		}
		if value, ok := raw["log_changes"].(bool); ok {
			settings.LogChanges = value
		}
		if value, ok := raw["live_reload"].(bool); ok {
			settings.LiveReload = value
		}
	}
	if value, ok := updates["public_origin"].(string); ok {
		cfg.Server.PublicOrigin = value
	}
}
