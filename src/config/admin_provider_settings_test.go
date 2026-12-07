package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeleteAdminAuthProviderRemovesWinningLayerAndSecret(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := "server:\n  auth:\n    oidc:\n      providers:\n        - name: shared\n          issuer: https://old.example.com\n        - name: keep\n          issuer: https://keep.example.com\n"
	winning := "server:\n  auth:\n    oidc:\n      providers:\n        - name: shared\n          issuer: https://new.example.com\n        - name: overlay-only\n          issuer: https://overlay.example.com\n"
	secrets := "server:\n  auth:\n    oidc:\n      providers:\n        - name: shared\n          client_secret: hidden\n        - name: other\n          client_secret: preserve\n"
	for filename, contents := range map[string]string{
		"server.yml": base,
		filepath.Join("server.d", "security.yml"): winning,
		"secrets.yml": secrets,
	} {
		if err := os.WriteFile(filepath.Join(dir, filename), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := DeleteAdminAuthProvider(dir, "oidc", "shared"); err != nil {
		t.Fatalf("DeleteAdminAuthProvider() error = %v", err)
	}
	baseAfter, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(baseAfter), "name: shared") {
		t.Fatal("base provider was removed instead of preserving lower-layer configuration")
	}
	winnerAfter, err := os.ReadFile(filepath.Join(dir, "server.d", "security.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(winnerAfter), "name: shared") || !strings.Contains(string(winnerAfter), "name: overlay-only") {
		t.Fatalf("winning layer after delete = %s", winnerAfter)
	}
	secretsAfter, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretsAfter), "name: shared") || !strings.Contains(string(secretsAfter), "name: other") {
		t.Fatalf("secrets after delete = %s", secretsAfter)
	}
}

func TestDeleteAdminAuthProviderRejectsInvalidAndMissing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteAdminAuthProvider(dir, "unknown", "provider"); err == nil {
		t.Fatal("unsupported provider family was accepted")
	}
	if err := DeleteAdminAuthProvider(dir, "ldap", "missing"); !os.IsNotExist(err) {
		t.Fatalf("missing provider error = %v, want os.ErrNotExist", err)
	}
}

func TestSAMLProviderConfigLoadsCertificatePEMAndDeleteDefault(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"auth": map[string]any{"saml": map[string]any{"providers": []any{map[string]any{"name": "work", "sp_cert_pem": "certificate", "sp_private_key_pem": "encrypted", "auto_generate_cert": false}}}}}})
	if len(cfg.Auth.SAML.Providers) != 1 {
		t.Fatalf("providers = %+v", cfg.Auth.SAML.Providers)
	}
	provider := cfg.Auth.SAML.Providers[0]
	if provider.SPCertPEM != "certificate" || provider.SPPrivateKeyPEM != "encrypted" || !provider.RevokeSessionsOnDelete {
		t.Fatalf("provider config = %+v", provider)
	}
}

func TestSAMLProviderPrivateKeyIsEncryptedWhenPersisted(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secrets := "server:\n  security:\n    encryption_key: " + key + "\n    encryption_key_version: 1\n"
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	privateKey := "private-key-material"
	settings := map[string]any{"auth": map[string]any{"saml": map[string]any{"providers": []any{map[string]any{"name": "work", "sp_cert_pem": "certificate-material", "sp_private_key_pem": privateKey}}}}}
	if err := WriteAdminSecuritySettings(dir, settings); err != nil {
		t.Fatalf("WriteAdminSecuritySettings() error = %v", err)
	}
	server, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), privateKey) || !strings.Contains(string(server), "certificate-material") {
		t.Fatalf("server config contains unsafe SAML credential representation: %s", server)
	}
	stored, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), privateKey) || !strings.Contains(string(stored), "enc:v1:") {
		t.Fatalf("SAML private key was not encrypted in secrets.yml: %s", stored)
	}
}
