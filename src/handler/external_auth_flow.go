package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

var externalRolePriority = []string{"admin", "moderator", "user"}

// externalRole resolves the highest mapped role matched by exact group value.
func externalRole(groups []string, mappings map[string][]string) string {
	for _, role := range externalRolePriority {
		for _, group := range groups {
			for _, mapped := range mappings[role] {
				if group == mapped {
					return role
				}
			}
		}
	}
	return "user"
}

func recordExternalAuthAudit(db *gorm.DB, r *http.Request, providerType, providerName string, success bool) {
	recordExternalAuthAuditReason(db, r, providerType, providerName, success, "")
}

func recordExternalAuthAuditReason(db *gorm.DB, r *http.Request, providerType, providerName string, success bool, reason string) {
	if db == nil || r == nil {
		return
	}
	result := "failed"
	action := providerType + ".login_failed"
	severity := model.AuditSeverityWarning
	if success {
		result = "success"
		action = providerType + ".login_success"
		severity = model.AuditSeverityInfo
	}
	metadataValues := map[string]string{"provider": providerName, "result": result, "occurred_at": time.Now().UTC().Format(time.RFC3339)}
	if reason != "" {
		metadataValues["reason"] = reason
	}
	metadata, _ := json.Marshal(metadataValues)
	_ = db.Create(&model.AuditLog{
		ActorKind: "external_provider", Action: action, EntityType: "external_auth",
		EntityName: providerName, Description: "External authentication " + result,
		IPAddress: middleware.ClientIP(r), UserAgent: r.UserAgent(), Method: r.Method,
		Path: r.URL.Path, StatusCode: http.StatusOK, Source: providerType,
		Severity: severity, Category: model.AuditCategorySecurity,
		Metadata: string(metadata),
	}).Error
}

func revokeExternalAdminWhenUnmapped(db *gorm.DB, providerType, providerName, externalID string) error {
	identity, err := model.FindExternalIdentityForAccount(db, providerType, providerName, externalID, "server_admin")
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	var admin model.ServerAdmin
	if err := db.First(&admin, identity.AccountID).Error; err != nil {
		return err
	}
	if admin.IsPrimary {
		return nil
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&admin).Update("is_active", false).Error; err != nil {
			return err
		}
		if err := tx.Where("admin_id = ? AND source = ?", admin.ID, providerType+":"+providerName).Delete(&model.AdminSession{}).Error; err != nil {
			return err
		}
		return tx.Model(&model.ServerAdminAPIToken{}).Where("admin_id = ? AND source = ?", admin.ID, providerType+":"+providerName).Updates(map[string]any{"is_active": false, "revoked_at": time.Now().UTC()}).Error
	}); err != nil {
		return err
	}
	return nil
}

func externalAdminGroupMatch(groups, adminGroups []string) bool {
	for _, group := range groups {
		for _, adminGroup := range adminGroups {
			if group == adminGroup {
				return true
			}
		}
	}
	return false
}

func normalizeExternalUsername(candidate string) string {
	candidate = strings.TrimSpace(candidate)
	candidate = strings.TrimPrefix(candidate, "@")
	if at := strings.IndexByte(candidate, '@'); at >= 0 {
		candidate = candidate[:at]
	}
	return candidate
}

func enabledOIDCProvider(cfg *config.Config, name string) (config.OIDCProviderConfig, bool) {
	if cfg == nil || !cfg.Auth.OIDC.Enabled || name == "" {
		return config.OIDCProviderConfig{}, false
	}
	for _, provider := range cfg.Auth.OIDC.Providers {
		if provider.Enabled && provider.Name == name {
			return provider, true
		}
	}
	return config.OIDCProviderConfig{}, false
}

func enabledLDAPProvider(cfg *config.Config, name string) (config.LDAPProviderConfig, bool) {
	if cfg == nil || !cfg.Auth.LDAP.Enabled || name == "" {
		return config.LDAPProviderConfig{}, false
	}
	for _, provider := range cfg.Auth.LDAP.Providers {
		if provider.Enabled && provider.Name == name {
			return provider, true
		}
	}
	return config.LDAPProviderConfig{}, false
}

func enabledSAMLProvider(cfg *config.Config, name string) (config.SAMLProviderConfig, bool) {
	if cfg == nil || !cfg.Auth.SAML.Enabled || name == "" {
		return config.SAMLProviderConfig{}, false
	}
	for _, provider := range cfg.Auth.SAML.Providers {
		if provider.Enabled && provider.Name == name {
			return provider, true
		}
	}
	return config.SAMLProviderConfig{}, false
}

func externalRoleForIdentity(cfg *config.Config, identity model.ExternalAuthIdentity) string {
	switch identity.ProviderType {
	case "oidc":
		if provider, ok := enabledOIDCProvider(cfg, identity.ProviderName); ok {
			return externalRole(identity.Groups, provider.RoleMapping)
		}
	case "ldap":
		if provider, ok := enabledLDAPProvider(cfg, identity.ProviderName); ok {
			return externalRole(identity.Groups, provider.RoleMapping)
		}
	case "saml":
		if provider, ok := enabledSAMLProvider(cfg, identity.ProviderName); ok {
			return externalRole(identity.Groups, provider.RoleMapping)
		}
	}
	return "user"
}
