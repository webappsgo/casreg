package handler

import (
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestExternalIdentityMappings(t *testing.T) {
	if got := externalRole([]string{"users", "support"}, map[string][]string{"admin": {"admins"}, "moderator": {"support"}}); got != "moderator" {
		t.Fatalf("mapped role=%q; want moderator", got)
	}
	if got := externalRole([]string{"admins", "support"}, map[string][]string{"admin": {"admins"}, "moderator": {"support"}}); got != "admin" {
		t.Fatalf("highest mapped role=%q; want admin", got)
	}
	if !externalAdminGroupMatch([]string{"admins"}, []string{"admins"}) || externalAdminGroupMatch([]string{"Admins"}, []string{"admins"}) {
		t.Fatal("admin group matching must be exact")
	}
}

func TestExternalUsernameNormalization(t *testing.T) {
	for input, want := range map[string]string{"@alice": "alice", "alice@example.test": "alice", " @alice@example.test ": "alice", "alice": "alice"} {
		if got := normalizeExternalUsername(input); got != want {
			t.Errorf("normalizeExternalUsername(%q)=%q; want %q", input, got, want)
		}
	}
}

func TestExternalAuthProviderEnabledLookup(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.OIDC.Enabled = true
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "work", Enabled: true}, {Name: "off", Enabled: false}}
	cfg.Auth.LDAP.Enabled = true
	cfg.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "directory", Enabled: true}}
	cfg.Auth.SAML.Enabled = true
	cfg.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "sso", Enabled: true}}

	if _, ok := enabledOIDCProvider(cfg, "work"); !ok {
		t.Fatal("enabled OIDC provider was not resolved")
	}
	if _, ok := enabledOIDCProvider(cfg, "off"); ok {
		t.Fatal("disabled OIDC provider was resolved")
	}
	if _, ok := enabledLDAPProvider(cfg, "directory"); !ok {
		t.Fatal("enabled LDAP provider was not resolved")
	}
	if _, ok := enabledSAMLProvider(cfg, "sso"); !ok {
		t.Fatal("enabled SAML provider was not resolved")
	}
	cfg.Auth.OIDC.Enabled = false
	if _, ok := enabledOIDCProvider(cfg, "work"); ok {
		t.Fatal("provider resolved while family was disabled")
	}
	if externalRole(nil, nil) != "user" {
		t.Fatal("unmapped provider role must default to user")
	}
}
