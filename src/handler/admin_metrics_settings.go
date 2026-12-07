package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

type metricsSettings struct {
	Enabled              bool `json:"enabled"`
	RootEnabled          bool `json:"root_enabled"`
	IncludeSystem        bool `json:"include_system"`
	IncludeRuntime       bool `json:"include_runtime"`
	AllowUnauthenticated bool `json:"allow_unauthenticated"`
}

func currentMetricsSettings(cfg *config.Config) metricsSettings {
	return metricsSettings{
		Enabled: cfg.Server.Metrics.Enabled, RootEnabled: cfg.Server.Metrics.RootEnabled,
		IncludeSystem: cfg.Server.Metrics.IncludeSystem, IncludeRuntime: cfg.Server.Metrics.IncludeRuntime,
		AllowUnauthenticated: cfg.Server.Metrics.AllowUnauthenticated,
	}
}

type metricsSettingsPatch struct {
	Enabled              *bool `json:"enabled"`
	RootEnabled          *bool `json:"root_enabled"`
	IncludeSystem        *bool `json:"include_system"`
	IncludeRuntime       *bool `json:"include_runtime"`
	AllowUnauthenticated *bool `json:"allow_unauthenticated"`
}

func saveMetricsPatch(cfg *config.Config, patch metricsSettingsPatch) error {
	settings := make(map[string]any, 5)
	if patch.Enabled != nil {
		settings["enabled"] = *patch.Enabled
	}
	if patch.RootEnabled != nil {
		setConfigMapPath(settings, []string{"root", "enabled"}, *patch.RootEnabled)
	}
	if patch.IncludeSystem != nil {
		settings["include_system"] = *patch.IncludeSystem
	}
	if patch.IncludeRuntime != nil {
		settings["include_runtime"] = *patch.IncludeRuntime
	}
	if patch.AllowUnauthenticated != nil {
		setConfigMapPath(settings, []string{"auth", "allow_unauthenticated"}, *patch.AllowUnauthenticated)
	}
	if len(settings) == 0 {
		return fmt.Errorf("at least one metrics setting is required")
	}
	if err := config.WriteMetricsSettings(cfg.ConfigDir, settings); err != nil {
		return fmt.Errorf("write metrics settings")
	}
	if patch.Enabled != nil {
		cfg.Server.Metrics.Enabled = *patch.Enabled
	}
	if patch.RootEnabled != nil {
		cfg.Server.Metrics.RootEnabled = *patch.RootEnabled
	}
	if patch.IncludeSystem != nil {
		cfg.Server.Metrics.IncludeSystem = *patch.IncludeSystem
	}
	if patch.IncludeRuntime != nil {
		cfg.Server.Metrics.IncludeRuntime = *patch.IncludeRuntime
	}
	if patch.AllowUnauthenticated != nil {
		cfg.Server.Metrics.AllowUnauthenticated = *patch.AllowUnauthenticated
	}
	return nil
}

func saveMetricsSettings(cfg *config.Config, values url.Values) error {
	settings := make(map[string]any, 5)
	parsed := make(map[string]bool, 5)
	for field, key := range map[string]string{
		"enabled": "enabled", "root_enabled": "root", "include_system": "include_system",
		"include_runtime": "include_runtime", "allow_unauthenticated": "auth.allow_unauthenticated",
	} {
		value, err := postedToggle(values[field])
		if err != nil {
			return fmt.Errorf("%s must be a boolean toggle", field)
		}
		parsed[field] = value
		setConfigMapPath(settings, strings.Split(key, "."), value)
	}
	if err := config.WriteMetricsSettings(cfg.ConfigDir, settings); err != nil {
		return fmt.Errorf("write metrics settings")
	}
	cfg.Server.Metrics.Enabled = parsed["enabled"]
	cfg.Server.Metrics.RootEnabled = parsed["root_enabled"]
	cfg.Server.Metrics.IncludeSystem = parsed["include_system"]
	cfg.Server.Metrics.IncludeRuntime = parsed["include_runtime"]
	cfg.Server.Metrics.AllowUnauthenticated = parsed["allow_unauthenticated"]
	return nil
}

func setConfigMapPath(target map[string]any, path []string, value any) {
	for _, part := range path[:len(path)-1] {
		child, ok := target[part].(map[string]any)
		if !ok {
			child = map[string]any{}
			target[part] = child
		}
		target = child
	}
	target[path[len(path)-1]] = value
}

func AdminMetricsWebAction(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil {
			http.Error(w, "Metrics configuration is unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/metrics?notice=invalid"), http.StatusSeeOther)
			return
		}
		allowed := map[string]bool{"csrf_token": true, "enabled": true, "root_enabled": true, "include_system": true, "include_runtime": true, "allow_unauthenticated": true}
		for key := range r.Form {
			if !allowed[key] {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/metrics?notice=invalid"), http.StatusSeeOther)
				return
			}
		}
		if err := saveMetricsSettings(cfg, r.Form); err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/metrics?notice=invalid"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/metrics?notice=saved"), http.StatusSeeOther)
	}
}

func AdminMetricsSettingsAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			writeError(w, r, http.StatusServiceUnavailable, "METRICS_UNAVAILABLE", "Metrics configuration is unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeSuccess(w, r, http.StatusOK, currentMetricsSettings(cfg))
		case http.MethodPatch:
			var patch metricsSettingsPatch
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&patch); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Metrics settings are invalid", nil)
				return
			}
			var extra any
			if err := decoder.Decode(&extra); err != io.EOF {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Metrics settings are invalid", nil)
				return
			}
			if err := saveMetricsPatch(cfg, patch); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, currentMetricsSettings(cfg))
		default:
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}
