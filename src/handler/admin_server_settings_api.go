package handler

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

// AdminServerSettingsAPI exposes the editable, non-secret listener settings
// shared with the server settings page.
func AdminServerSettingsAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if cfg == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Server settings are unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			writeSuccess(w, r, http.StatusOK, map[string]any{"settings": serverSettingsResponse(cfg)})
		case http.MethodPatch:
			updateServerSettings(w, r, cfg)
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

type serverSettingsPatch struct {
	Server struct {
		Port      *json.RawMessage `json:"port"`
		Mode      *string          `json:"mode"`
		FQDN      *string          `json:"fqdn"`
		Address   *string          `json:"address"`
		Daemonize *config.Bool     `json:"daemonize"`
		PIDFile   *config.Bool     `json:"pidfile"`
	} `json:"server"`
}

func updateServerSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var patch serverSettingsPatch
	if decoder.Decode(&patch) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Server settings are invalid", nil)
		return
	}
	if patch.Server.Port == nil && patch.Server.Mode == nil && patch.Server.FQDN == nil && patch.Server.Address == nil && patch.Server.Daemonize == nil && patch.Server.PIDFile == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one server setting is required", nil)
		return
	}
	portValue := any(cfg.Server.Port)
	if cfg.Server.HTTPSPort > 0 {
		portValue = strconv.Itoa(cfg.Server.Port) + "," + strconv.Itoa(cfg.Server.HTTPSPort)
	}
	if patch.Server.Port != nil {
		var value any
		if json.Unmarshal(*patch.Server.Port, &value) != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Port is invalid", nil)
			return
		}
		portValue = value
	}
	port, httpsPort, err := config.ParsePortSpec(portValue)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Port must be a valid HTTP port or HTTP,HTTPS pair", nil)
		return
	}
	mode := cfg.Server.Mode
	if patch.Server.Mode != nil {
		mode = strings.TrimSpace(*patch.Server.Mode)
	}
	if mode != "production" && mode != "development" && mode != "debug" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Mode is invalid", nil)
		return
	}
	fqdn := strings.TrimSuffix(strings.TrimSpace(cfg.Server.FQDN), ".")
	if patch.Server.FQDN != nil {
		fqdn = strings.TrimSuffix(strings.TrimSpace(*patch.Server.FQDN), ".")
	}
	if fqdn != "" && !validAdminFQDN(fqdn) {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "FQDN is invalid", nil)
		return
	}
	address := cfg.Server.Host
	if patch.Server.Address != nil {
		address = strings.TrimSpace(*patch.Server.Address)
	}
	if address == "" || net.ParseIP(strings.Trim(address, "[]")) == nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Listen address must be an IP address", nil)
		return
	}
	daemonize := cfg.Server.Daemonize
	if patch.Server.Daemonize != nil {
		daemonize = bool(*patch.Server.Daemonize)
	}
	pidfile := cfg.Server.PIDFileEnabled
	if patch.Server.PIDFile != nil {
		pidfile = bool(*patch.Server.PIDFile)
	}
	settings := map[string]any{"server": map[string]any{
		"port": port, "mode": mode, "fqdn": fqdn, "address": address,
		"daemonize": daemonize, "pidfile": pidfile,
	}}
	if err := config.WriteSetupConfig(cfg.ConfigDir, settings, nil); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Server settings could not be saved", nil)
		return
	}
	restartRequired := port != cfg.Server.Port || httpsPort != cfg.Server.HTTPSPort || mode != cfg.Server.Mode || address != cfg.Server.Host || daemonize != cfg.Server.Daemonize || pidfile != cfg.Server.PIDFileEnabled
	cfg.Server.Port, cfg.Server.HTTPSPort = port, httpsPort
	cfg.Server.Mode, cfg.Server.FQDN, cfg.Server.Host = mode, fqdn, address
	cfg.Server.Daemonize, cfg.Server.PIDFileEnabled = daemonize, pidfile
	cfg.Daemon = daemonize
	writeSuccess(w, r, http.StatusOK, map[string]any{"settings": serverSettingsResponse(cfg), "restart_required": restartRequired})
}

func serverSettingsResponse(cfg *config.Config) map[string]any {
	port := any(cfg.Server.Port)
	if cfg.Server.HTTPSPort > 0 {
		port = strings.Join([]string{strconv.Itoa(cfg.Server.Port), strconv.Itoa(cfg.Server.HTTPSPort)}, ",")
	}
	return map[string]any{
		"port": port, "mode": cfg.Server.Mode, "fqdn": cfg.Server.FQDN,
		"address": cfg.Server.Host, "daemonize": cfg.Server.Daemonize,
		"pidfile": cfg.Server.PIDFileEnabled,
	}
}
