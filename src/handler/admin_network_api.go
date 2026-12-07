package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/securitydata"
)

const adminNetworkBodyLimit = 1 << 20

var errAdminNetworkBodyTooLarge = errors.New("network API request body is too large")

type SecurityDataTaskFunc func(context.Context) error

var networkHeaderPattern = regexp.MustCompile(`^[!#$%&'*+.^_` + "`" + `|~0-9A-Za-z-]{1,64}$`)

// AdminNetworkAPI serves the network overview and its editable listener/proxy policy.
func AdminNetworkAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			writeSuccess(w, r, http.StatusOK, map[string]any{
				"listeners": []map[string]any{{"address": cfg.Server.Host, "port": cfg.Server.Port, "protocol": "http"},
					{"address": cfg.Server.Host, "port": cfg.Server.HTTPSPort, "protocol": "https", "enabled": cfg.Server.SSLEnabled}},
				"tls":             map[string]any{"enabled": cfg.Server.SSLEnabled, "minimum_version": cfg.Server.TLSMinVersion},
				"trusted_proxies": map[string]any{"additional": append([]string{}, cfg.Server.TrustedProxies.Additional...), "client_ip_header": cfg.Server.TrustedProxies.ClientIPHeader},
				"tor":             map[string]any{"enabled": cfg.Server.Tor.Expose}, "i2p": map[string]any{"enabled": cfg.Server.I2P.Enabled && cfg.Server.I2P.Expose},
			})
		case http.MethodPatch:
			var input map[string]json.RawMessage
			if !decodeNetworkObject(w, r, &input) {
				return
			}
			for key := range input {
				if key != "address" && key != "port" && key != "trusted_proxies" {
					writeError(w, r, http.StatusBadRequest, "INVALID_FIELD", "Unknown network setting", map[string]any{"field": key})
					return
				}
			}
			address := cfg.Server.Host
			port := cfg.Server.Port
			restart := false
			if raw, ok := input["address"]; ok {
				if decodeNetworkValue(raw, &address) != nil || strings.TrimSpace(address) == "" || len(address) > 255 {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Address is invalid", nil)
					return
				}
				restart = restart || address != cfg.Server.Host
			}
			if raw, ok := input["port"]; ok {
				if decodeNetworkValue(raw, &port) != nil || port < 1 || port > 65535 || port == cfg.Server.HTTPSPort {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Port is invalid", nil)
					return
				}
				restart = restart || port != cfg.Server.Port
			}
			trusted := append([]string{}, cfg.Server.TrustedProxies.Additional...)
			header := cfg.Server.TrustedProxies.ClientIPHeader
			if raw, ok := input["trusted_proxies"]; ok {
				var object map[string]json.RawMessage
				if decodeNetworkValue(raw, &object) != nil {
					writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "trusted_proxies must be an object", nil)
					return
				}
				for key := range object {
					if key != "additional" && key != "client_ip_header" {
						writeError(w, r, http.StatusBadRequest, "INVALID_FIELD", "Unknown trusted proxy setting", map[string]any{"field": key})
						return
					}
				}
				if value, ok := object["additional"]; ok {
					if decodeNetworkValue(value, &trusted) != nil || len(trusted) > 256 {
						writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Trusted proxy list is invalid", nil)
						return
					}
					for index := range trusted {
						prefix, err := netip.ParsePrefix(strings.TrimSpace(trusted[index]))
						if err != nil {
							address, addressErr := netip.ParseAddr(strings.TrimSpace(trusted[index]))
							if addressErr != nil {
								writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Trusted proxy entry is invalid", map[string]any{"index": index})
								return
							}
							prefix = netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen())
						}
						trusted[index] = prefix.Masked().String()
					}
				}
				if value, ok := object["client_ip_header"]; ok {
					if decodeNetworkValue(value, &header) != nil || (header != "auto" && !networkHeaderPattern.MatchString(header)) {
						writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Client IP header is invalid", nil)
						return
					}
				}
			}
			trustedSettings := map[string]any{"additional": trusted, "client_ip_header": header}
			if err := config.WriteNetworkSettings(cfg.ConfigDir, address, port, trustedSettings); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Network settings could not be saved", nil)
				return
			}
			cfg.Server.Host, cfg.Server.Port = address, port
			cfg.Server.TrustedProxies = config.TrustedProxiesConfig{Additional: trusted, ClientIPHeader: header}
			writeSuccess(w, r, http.StatusOK, map[string]any{"address": address, "port": port, "trusted_proxies": trustedSettings, "restart_required": restart})
		default:
			adminNetworkMethod(w, r, "GET, HEAD, PATCH")
		}
	}
}

// AdminBlocklistsAPI serves the blocklist policy, source inventory, checks and updates.
func AdminBlocklistsAPI(cfg *config.Config, manager *securitydata.BlocklistManager, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if manager == nil {
			writeError(w, r, http.StatusServiceUnavailable, "BLOCKLISTS_UNAVAILABLE", "Blocklist service is unavailable", nil)
			return
		}
		switch action {
		case "list", "stats":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				adminNetworkMethod(w, r, "GET, HEAD")
				return
			}
			sources := manager.Sources()
			total, blocked := manager.Summary()
			if action == "stats" {
				writeSuccess(w, r, http.StatusOK, map[string]any{"total_rules": total, "blocked_today": blocked})
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"enabled": cfg.Security.Blocklists.Enabled, "action": cfg.Security.Blocklists.Action, "auto_update": cfg.Security.Blocklists.AutoUpdate, "total_rules": total, "blocked_today": blocked, "sources": sources})
		case "settings":
			adminBlocklistSettings(w, r, cfg, manager)
		case "source-create":
			adminBlocklistSourceCreate(w, r, cfg, manager)
		case "source-update":
			adminBlocklistSourceUpdate(w, r, cfg, manager)
		case "source-delete":
			adminBlocklistSourceDelete(w, r, cfg, manager)
		case "update":
			if r.Method != http.MethodPost {
				adminNetworkMethod(w, r, http.MethodPost)
				return
			}
			force, err := requestForce(r)
			if err != nil {
				if errors.Is(err, errAdminNetworkBodyTooLarge) {
					writeError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Request body is too large", nil)
					return
				}
				writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "force must be a boolean", nil)
				return
			}
			results := manager.UpdateAll(r.Context(), force)
			writeSuccess(w, r, http.StatusOK, map[string]any{"started": true, "results": results})
		case "update-source":
			if r.Method != http.MethodPost {
				adminNetworkMethod(w, r, http.MethodPost)
				return
			}
			force, err := requestForce(r)
			if err != nil {
				if errors.Is(err, errAdminNetworkBodyTooLarge) {
					writeError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Request body is too large", nil)
					return
				}
				writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "force must be a boolean", nil)
				return
			}
			id := chi.URLParam(r, "name")
			if id == "" {
				id = chi.URLParam(r, "id")
			}
			result := manager.UpdateSource(r.Context(), id, force)
			if result.ErrorCode == "not_found" {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", result.Message, nil)
				return
			}
			if result.ErrorCode == "update_conflict" {
				writeError(w, r, http.StatusConflict, "STALE_UPDATE", result.Message, nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, result)
		case "check":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				adminNetworkMethod(w, r, "GET, HEAD")
				return
			}
			ip := chi.URLParam(r, "ip")
			blocked, matched, matchedRange, err := manager.CheckIP(ip)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "IP address is invalid", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"ip": ip, "blocked": blocked, "matched_lists": matched, "matched_range": matchedRange})
		default:
			http.NotFound(w, r)
		}
	}
}

func adminBlocklistSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config, manager *securitydata.BlocklistManager) {
	if r.Method != http.MethodPatch {
		adminNetworkMethod(w, r, "PATCH")
		return
	}
	var input map[string]json.RawMessage
	if !decodeNetworkObject(w, r, &input) {
		return
	}
	settings := cfg.Security.Blocklists
	for key, raw := range input {
		switch key {
		case "enabled":
			if decodeNetworkValue(raw, &settings.Enabled) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "auto_update":
			if decodeNetworkValue(raw, &settings.AutoUpdate) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "action":
			if decodeNetworkValue(raw, &settings.Action) != nil || (settings.Action != "reject" && settings.Action != "drop") {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "reject_message":
			if decodeNetworkValue(raw, &settings.RejectMessage) != nil || len(settings.RejectMessage) > 512 {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "log_blocked":
			if decodeNetworkValue(raw, &settings.LogBlocked) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		default:
			adminNetworkInvalidField(w, r, key)
			return
		}
	}
	if len(input) == 0 {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one setting is required", nil)
		return
	}
	if err := persistBlocklists(cfg, settings); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Blocklist settings could not be saved", nil)
		return
	}
	cfg.Security.Blocklists = settings
	manager.ReplaceConfig(settings)
	writeSuccess(w, r, http.StatusOK, map[string]any{"enabled": settings.Enabled, "auto_update": settings.AutoUpdate, "action": settings.Action, "reject_message": settings.RejectMessage, "log_blocked": settings.LogBlocked})
}

func adminBlocklistSourceCreate(w http.ResponseWriter, r *http.Request, cfg *config.Config, manager *securitydata.BlocklistManager) {
	if r.Method != http.MethodPost {
		adminNetworkMethod(w, r, http.MethodPost)
		return
	}
	var input struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		URL     string `json:"url"`
		Format  string `json:"format"`
		Enabled *bool  `json:"enabled"`
	}
	if !decodeNetworkObject(w, r, &input) {
		return
	}
	if input.Format == "" {
		input.Format = "auto"
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	candidate := cfg.Security.Blocklists
	for _, current := range candidate.ExtraSources {
		if current.ID == input.ID {
			writeError(w, r, http.StatusConflict, "DUPLICATE_SOURCE", "Blocklist source already exists", nil)
			return
		}
	}
	source := config.BlocklistSourceConfig{ID: input.ID, Type: input.Type, URL: input.URL, Format: input.Format, Enabled: enabled}
	candidate.ExtraSources = append(candidate.ExtraSources, source)
	if err := validateBlocklistCandidate(candidate); err != nil {
		writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", err.Error(), nil)
		return
	}
	if err := persistBlocklists(cfg, candidate); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Blocklist source could not be saved", nil)
		return
	}
	cfg.Security.Blocklists = candidate
	manager.ReplaceConfig(candidate)
	writeSuccess(w, r, http.StatusCreated, map[string]any{"id": source.ID, "type": source.Type, "url": source.URL, "format": source.Format, "enabled": source.Enabled, "rule_count": 0, "last_error": "", "file_size": 0})
}

func adminBlocklistSourceUpdate(w http.ResponseWriter, r *http.Request, cfg *config.Config, manager *securitydata.BlocklistManager) {
	if r.Method != http.MethodPatch {
		adminNetworkMethod(w, r, http.MethodPatch)
		return
	}
	id := chi.URLParam(r, "id")
	if id == "firehol_level1" {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "The built-in source is read-only", nil)
		return
	}
	var input map[string]json.RawMessage
	if !decodeNetworkObject(w, r, &input) {
		return
	}
	if _, ok := input["id"]; ok {
		writeError(w, r, http.StatusUnprocessableEntity, "IMMUTABLE_FIELD", "The source id is immutable", nil)
		return
	}
	candidate := cfg.Security.Blocklists
	index := -1
	for i := range candidate.ExtraSources {
		if candidate.ExtraSources[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Blocklist source not found", nil)
		return
	}
	source := candidate.ExtraSources[index]
	for key, raw := range input {
		switch key {
		case "type":
			if decodeNetworkValue(raw, &source.Type) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "url":
			if decodeNetworkValue(raw, &source.URL) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "format":
			if decodeNetworkValue(raw, &source.Format) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		case "enabled":
			if decodeNetworkValue(raw, &source.Enabled) != nil {
				adminNetworkInvalidField(w, r, key)
				return
			}
		default:
			adminNetworkInvalidField(w, r, key)
			return
		}
	}
	candidate.ExtraSources[index] = source
	if err := validateBlocklistCandidate(candidate); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
		return
	}
	if source.Type != cfg.Security.Blocklists.ExtraSources[index].Type || source.Format != cfg.Security.Blocklists.ExtraSources[index].Format {
		if err := manager.ValidateReclassification(id, source.Type, source.Format); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Stored source data does not match the requested parser", nil)
			return
		}
	}
	if err := persistBlocklists(cfg, candidate); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Blocklist source could not be saved", nil)
		return
	}
	cfg.Security.Blocklists = candidate
	manager.ReplaceConfig(candidate)
	for _, state := range manager.Sources() {
		if state.ID == id {
			writeSuccess(w, r, http.StatusOK, state)
			return
		}
	}
	writeSuccess(w, r, http.StatusOK, source)
}

func adminBlocklistSourceDelete(w http.ResponseWriter, r *http.Request, cfg *config.Config, manager *securitydata.BlocklistManager) {
	if r.Method != http.MethodDelete {
		adminNetworkMethod(w, r, http.MethodDelete)
		return
	}
	id := chi.URLParam(r, "id")
	if id == "firehol_level1" {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "The built-in source is read-only", nil)
		return
	}
	candidate := cfg.Security.Blocklists
	filtered := make([]config.BlocklistSourceConfig, 0, len(candidate.ExtraSources))
	found := false
	for _, source := range candidate.ExtraSources {
		if source.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, source)
	}
	if !found {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Blocklist source not found", nil)
		return
	}
	candidate.ExtraSources = filtered
	if err := persistBlocklists(cfg, candidate); err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Blocklist source could not be removed", nil)
		return
	}
	cfg.Security.Blocklists = candidate
	manager.ReplaceConfig(candidate)
	w.WriteHeader(http.StatusNoContent)
}

// AdminGeoIPAPI exposes the six operator policy keys and database metadata.
func AdminGeoIPAPI(cfg *config.Config, manager *securitydata.GeoIPManager, action string, updateTask ...SecurityDataTaskFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if action == "update" {
			if r.Method != http.MethodPost {
				adminNetworkMethod(w, r, http.MethodPost)
				return
			}
			if manager == nil {
				writeError(w, r, http.StatusServiceUnavailable, "GEOIP_UNAVAILABLE", "GeoIP database service is unavailable", nil)
				return
			}
			results := []securitydata.BlocklistUpdateResult{}
			if len(updateTask) > 0 && updateTask[0] != nil {
				if err := updateTask[0](r.Context()); err != nil {
					writeError(w, r, http.StatusConflict, "TASK_UNAVAILABLE", "GeoIP update task could not be started", nil)
					return
				}
			} else {
				results = manager.UpdateAll(r.Context())
			}
			writeSuccess(w, r, http.StatusAccepted, map[string]any{"started": true, "results": results})
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			policy := geoIPPolicy(cfg.GeoIP)
			if manager != nil {
				policy["databases"] = manager.Databases()
			} else {
				policy["databases"] = securitydata.UnavailableGeoIPDatabases()
			}
			writeSuccess(w, r, http.StatusOK, policy)
		case http.MethodPatch:
			var input map[string]json.RawMessage
			if !decodeNetworkObject(w, r, &input) {
				return
			}
			candidate := cfg.GeoIP
			for key, raw := range input {
				switch key {
				case "deny_countries":
					if decodeNetworkValue(raw, &candidate.DenyCountries) != nil || candidate.DenyCountries == nil {
						adminNetworkInvalidField(w, r, key)
						return
					}
				case "allow_countries":
					if decodeNetworkValue(raw, &candidate.AllowCountries) != nil || candidate.AllowCountries == nil {
						adminNetworkInvalidField(w, r, key)
						return
					}
				case "unknown_behavior":
					if decodeNetworkValue(raw, &candidate.UnknownBehavior) != nil {
						adminNetworkInvalidField(w, r, key)
						return
					}
				case "tor_behavior":
					if decodeNetworkValue(raw, &candidate.TorBehavior) != nil {
						adminNetworkInvalidField(w, r, key)
						return
					}
				case "content_restrictions":
					if decodeNetworkValue(raw, &candidate.ContentRestrictions) != nil || candidate.ContentRestrictions == nil {
						adminNetworkInvalidField(w, r, key)
						return
					}
				case "presets":
					if decodeNetworkValue(raw, &candidate.Presets) != nil || candidate.Presets == nil {
						adminNetworkInvalidField(w, r, key)
						return
					}
				default:
					adminNetworkInvalidField(w, r, key)
					return
				}
			}
			if len(input) == 0 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one GeoIP setting is required", nil)
				return
			}
			if err := validateGeoIPPolicy(candidate); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			geo := geoIPConfigMap(candidate)
			if err := config.WriteSecurityConfig(cfg.ConfigDir, nil, geo); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "GeoIP settings could not be saved", nil)
				return
			}
			cfg.GeoIP = candidate
			if manager != nil {
				manager.ReplaceConfig(candidate)
			}
			writeSuccess(w, r, http.StatusOK, geoIPPolicy(candidate))
		default:
			adminNetworkMethod(w, r, "GET, HEAD, PATCH")
		}
	}
}

func decodeNetworkObject(w http.ResponseWriter, r *http.Request, target any) bool {
	if r.Body == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A JSON object is required", nil)
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, adminNetworkBodyLimit+1))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid JSON object is required", nil)
		return false
	}
	if len(body) > adminNetworkBodyLimit {
		writeError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Request body is too large", nil)
		return false
	}
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A JSON object is required", nil)
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid JSON object is required", nil)
		return false
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Request must contain exactly one JSON value", nil)
		return false
	}
	return true
}

func decodeNetworkValue(raw json.RawMessage, target any) error {
	if strings.TrimSpace(string(raw)) == "null" {
		return fmt.Errorf("null is not a valid setting value")
	}
	return json.Unmarshal(raw, target)
}

func validateBlocklistCandidate(value config.BlocklistsConfig) error {
	return config.ValidateBlocklists(value)
}

func persistBlocklists(cfg *config.Config, value config.BlocklistsConfig) error {
	sources := make([]map[string]any, 0, len(value.ExtraSources))
	for _, source := range value.ExtraSources {
		sources = append(sources, map[string]any{"id": source.ID, "type": source.Type, "url": source.URL, "format": source.Format, "enabled": source.Enabled})
	}
	return config.WriteSecurityConfig(cfg.ConfigDir, map[string]any{"enabled": value.Enabled, "auto_update": value.AutoUpdate, "action": value.Action, "reject_message": value.RejectMessage, "log_blocked": value.LogBlocked, "extra_sources": sources}, nil)
}

func geoIPPolicy(value config.GeoIPConfig) map[string]any {
	return map[string]any{"deny_countries": value.DenyCountries, "allow_countries": value.AllowCountries, "unknown_behavior": value.UnknownBehavior, "tor_behavior": value.TorBehavior, "content_restrictions": value.ContentRestrictions, "presets": value.Presets}
}

func geoIPConfigMap(value config.GeoIPConfig) map[string]any { return geoIPPolicy(value) }

func validateGeoIPPolicy(value config.GeoIPConfig) error {
	if value.UnknownBehavior != "allow" && value.UnknownBehavior != "block" {
		return fmt.Errorf("unknown_behavior must be allow or block")
	}
	if value.TorBehavior != "allow" && value.TorBehavior != "block" {
		return fmt.Errorf("tor_behavior must be allow or block")
	}
	for _, list := range [][]string{value.DenyCountries, value.AllowCountries} {
		for _, country := range list {
			if len(country) != 2 || country != strings.ToUpper(country) || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				return fmt.Errorf("country codes must be uppercase ISO alpha-2 codes")
			}
		}
	}
	for name, codes := range value.Presets {
		if len(name) < 1 || len(name) > 64 || len(codes) > 250 {
			return fmt.Errorf("preset name or country list is invalid")
		}
		for _, country := range codes {
			if len(country) != 2 || country != strings.ToUpper(country) || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				return fmt.Errorf("preset contains an invalid country code")
			}
		}
	}
	for key, identifiers := range value.ContentRestrictions {
		if key != "UNKNOWN" && key != "TOR" && (len(key) != 2 || key != strings.ToUpper(key)) {
			return fmt.Errorf("content restriction country key is invalid")
		}
		for _, identifier := range identifiers {
			if !strings.Contains(identifier, ":") || len(identifier) > 256 {
				return fmt.Errorf("content restriction resource identifier is invalid")
			}
		}
	}
	return nil
}

func requestForce(r *http.Request) (bool, error) {
	if r.Body == nil || r.ContentLength == 0 {
		return false, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, adminNetworkBodyLimit+1))
	if err != nil {
		return false, fmt.Errorf("invalid request")
	}
	if len(body) > adminNetworkBodyLimit {
		return false, errAdminNetworkBodyTooLarge
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return false, nil
	}
	var input map[string]json.RawMessage
	if len(bytes.TrimSpace(body)) == 0 || bytes.TrimSpace(body)[0] != '{' || json.Unmarshal(body, &input) != nil || input == nil {
		return false, fmt.Errorf("invalid request")
	}
	for key := range input {
		if key != "force" {
			return false, fmt.Errorf("unknown field")
		}
	}
	if raw := input["force"]; len(raw) > 0 {
		var force bool
		if decodeNetworkValue(raw, &force) != nil {
			return false, fmt.Errorf("force must be boolean")
		}
		return force, nil
	}
	return false, nil
}

func adminNetworkMethod(w http.ResponseWriter, r *http.Request, allowed string) {
	w.Header().Set("Allow", allowed)
	writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
}

func adminNetworkInvalidField(w http.ResponseWriter, r *http.Request, key string) {
	writeError(w, r, http.StatusBadRequest, "INVALID_FIELD", "Network setting is invalid", map[string]any{"field": key})
}
