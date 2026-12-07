package handler

import (
	"net/http"

	"github.com/webappsgo/casreg/src/config"
)

type externalAuthProviderSummary struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
}

// LDAPAuthProviders lists enabled LDAP providers for API login selection.
func LDAPAuthProviders(cfg *config.Config) http.HandlerFunc {
	return externalAuthProviderList(cfg, "ldap")
}

// SAMLAuthProviders lists enabled SAML providers for API login selection.
func SAMLAuthProviders(cfg *config.Config) http.HandlerFunc {
	return externalAuthProviderList(cfg, "saml")
}

func externalAuthProviderList(cfg *config.Config, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		providers := make([]externalAuthProviderSummary, 0)
		switch kind {
		case "ldap":
			if cfg.Auth.LDAP.Enabled {
				for _, provider := range cfg.Auth.LDAP.Providers {
					if provider.Enabled && provider.Name != "" {
						providers = append(providers, externalAuthProviderSummary{ID: provider.Name, DisplayName: provider.DisplayName})
					}
				}
			}
		case "saml":
			if cfg.Auth.SAML.Enabled {
				for _, provider := range cfg.Auth.SAML.Providers {
					if provider.Enabled && provider.Name != "" {
						providers = append(providers, externalAuthProviderSummary{ID: provider.Name, DisplayName: provider.DisplayName})
					}
				}
			}
		default:
			http.NotFound(w, r)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"providers": providers})
	}
}
