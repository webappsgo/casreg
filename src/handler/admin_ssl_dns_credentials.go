package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type dnsCredentialVariable struct {
	Name string `json:"name"`
	Set  bool   `json:"set"`
}

type dnsCredentialStatus struct {
	Provider    string                  `json:"provider"`
	Variables   []dnsCredentialVariable `json:"variables"`
	ValidatedAt *string                 `json:"validated_at"`
}

var dnsCredentialNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// AdminDNSCredentialsAPI reports configured DNS credential names and accepts
// write-only credential updates after a current-password check.
func AdminDNSCredentialsAPI(cfg *config.Config, db *gorm.DB, runtime sslRuntime) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Server configuration is unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			view, err := dnsCredentialStatusView(cfg, db)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "DNS credential status is unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, view)
		case http.MethodPatch:
			admin := middleware.GetServerAdminFromContext(r.Context())
			if admin == nil {
				writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
				return
			}
			request, status, code, message := decodeDNSCredentialPatch(w, r)
			if status != 0 {
				writeError(w, r, status, code, message, nil)
				return
			}
			if cfg.Server.LetsEncrypt.DNSProvider == "" {
				writeError(w, r, http.StatusUnprocessableEntity, "DNS_PROVIDER_REQUIRED", "A DNS provider must be configured", nil)
				return
			}
			var current model.ServerAdmin
			if db == nil || db.First(&current, admin.ID).Error != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify administrator credentials", nil)
				return
			}
			if current.CheckPassword(request.CurrentPassword) != nil {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
				return
			}
			credentials := cloneDNSCredentials(cfg.Server.LetsEncrypt.DNSCredentials)
			if request.Clear {
				credentials = make(map[string]string)
			}
			changed := make([]string, 0, len(request.Credentials))
			for name, raw := range request.Credentials {
				if !dnsCredentialNamePattern.MatchString(name) {
					writeError(w, r, http.StatusUnprocessableEntity, "DNS_CREDENTIAL_NAME_INVALID", "A DNS credential name is invalid", nil)
					return
				}
				if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
					if _, exists := credentials[name]; exists {
						changed = append(changed, name)
					}
					delete(credentials, name)
					continue
				}
				var value string
				if err := json.Unmarshal(raw, &value); err != nil || len(value) > 4096 || strings.ContainsRune(value, '\x00') {
					writeError(w, r, http.StatusUnprocessableEntity, "DNS_CREDENTIAL_VALUE_INVALID", "A DNS credential value is invalid", nil)
					return
				}
				if previous, exists := credentials[name]; !exists || previous != value {
					changed = append(changed, name)
				}
				credentials[name] = value
			}
			if request.Clear {
				for name := range cfg.Server.LetsEncrypt.DNSCredentials {
					changed = append(changed, name)
				}
			}
			if cfg.ConfigDir == "" || cfg.Security.EncryptionKey == "" {
				writeError(w, r, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "DNS credentials could not be saved", nil)
				return
			}
			if err := config.StoreDNSCredentials(cfg.ConfigDir, cfg.Security.EncryptionKey, credentials); err != nil {
				writeError(w, r, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "DNS credentials could not be saved", nil)
				return
			}
			cfg.Server.LetsEncrypt.DNSCredentials = credentials
			if len(changed) > 0 {
				if err := model.SetDNSCredentialsValidatedAt(db, nil); err != nil {
					writeError(w, r, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "DNS credential validation status could not be cleared", nil)
					return
				}
			}
			warnings := make([]string, 0, 1)
			if runtime != nil {
				if err := runtime.ValidateDNSProviderConfig(cfg.Server.LetsEncrypt.DNSProvider, credentials); err != nil {
					if variable := missingDNSVariable(err.Error()); variable != "" {
						warnings = append(warnings, variable)
					}
				}
			}
			sort.Strings(changed)
			changed = uniqueStrings(changed)
			if len(changed) > 0 {
				audit := model.AuditLog{ActorKind: "server_admin", ActorID: admin.ID, Action: "config.updated", EntityType: model.AuditEntityConfig, EntityName: "dns_credentials", Description: "DNS credential variable names updated: " + strings.Join(changed, ","), IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration}
				if err := audit.SetMetadata(map[string]any{"variable_names": changed}); err != nil || db.Create(&audit).Error != nil {
					writeError(w, r, http.StatusInternalServerError, "AUDIT_WRITE_FAILED", "DNS credentials were saved but the change could not be audited", nil)
					return
				}
			}
			statusView, err := dnsCredentialStatusView(cfg, db)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "DNS credential status is unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"saved": true, "variables": statusView.Variables, "warnings": warnings})
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

type dnsCredentialPatchRequest struct {
	Credentials     map[string]json.RawMessage `json:"credentials"`
	Clear           bool                       `json:"clear"`
	CurrentPassword string                     `json:"current_password"`
}

func decodeDNSCredentialPatch(w http.ResponseWriter, r *http.Request) (dnsCredentialPatchRequest, int, string, string) {
	var request dnsCredentialPatchRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxIdentityRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, http.StatusBadRequest, "INVALID_REQUEST", "DNS credential fields are invalid"
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return request, http.StatusBadRequest, "INVALID_REQUEST", "Request must contain one JSON object"
	}
	if request.Credentials == nil || strings.TrimSpace(request.CurrentPassword) == "" {
		return request, http.StatusBadRequest, "INVALID_REQUEST", "Credentials and current_password are required"
	}
	return request, 0, "", ""
}

func dnsCredentialStatusView(cfg *config.Config, db *gorm.DB) (dnsCredentialStatus, error) {
	status := dnsCredentialStatus{Provider: cfg.Server.LetsEncrypt.DNSProvider}
	if db != nil {
		validatedAt, err := model.DNSCredentialsValidatedAt(db)
		if err != nil {
			return dnsCredentialStatus{}, err
		}
		if validatedAt != nil {
			value := validatedAt.Format(time.RFC3339)
			status.ValidatedAt = &value
		}
	}
	names := make(map[string]bool)
	if known, _ := providerCredentialNames(status.Provider); len(known) > 0 {
		for _, name := range known {
			names[name] = false
		}
	}
	for name := range cfg.Server.LetsEncrypt.DNSCredentials {
		names[name] = true
	}
	status.Variables = make([]dnsCredentialVariable, 0, len(names))
	for name, set := range names {
		status.Variables = append(status.Variables, dnsCredentialVariable{Name: name, Set: set})
	}
	sort.Slice(status.Variables, func(i, j int) bool { return status.Variables[i].Name < status.Variables[j].Name })
	return status, nil
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}
