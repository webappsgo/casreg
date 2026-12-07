package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

type sslRuntimeStub struct {
	managed       bool
	err           error
	validationErr error
	called        int
}

func (s *sslRuntimeStub) IsAppManaged() bool                     { return s.managed }
func (*sslRuntimeStub) EnsureCertificate(context.Context) error  { return nil }
func (s *sslRuntimeStub) RenewCertificate(context.Context) error { s.called++; return s.err }
func (*sslRuntimeStub) CertificateStatus() (string, time.Time, time.Time, string) {
	return "/etc/letsencrypt/live/registry.example.com/fullchain.pem", time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), time.Time{}, ""
}
func (s *sslRuntimeStub) ValidateDNSProviderConfig(string, map[string]string) error {
	return s.validationErr
}

func TestAdminSSLAPIRedactsSecretsAndPersistsPartialUpdates(t *testing.T) {
	db, cfg, _, _ := newAdminPageFlow(t)
	cfg.ConfigDir = t.TempDir()
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	cfg.Server.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "must-not-leak"}
	cfg.Server.LetsEncrypt.Domains = []string{"registry.example.com"}
	cfg.Server.LetsEncrypt.Enabled = true
	cfg.Server.LetsEncrypt.Email = "ops@example.test"
	cfg.Server.LetsEncrypt.Challenge = "dns-01"
	cfg.Server.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.TLSMinVersion = "TLS1.2"
	runtime := &sslRuntimeStub{managed: true}
	handler := AdminSSLAPI(cfg, db, runtime)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ssl", nil))
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "must-not-leak") || !strings.Contains(response.Body.String(), "registry.example.com") || !strings.Contains(response.Body.String(), "certificate_source") {
		t.Fatalf("safe SSL GET status=%d body=%s", response.Code, response.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, "/ssl", strings.NewReader(`{"domains":["registry.example.com","images.example.com"],"letsencrypt":{"staging":"affirmative"}}`))
	patch.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, patch)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "restart_required") || !cfg.Server.LetsEncrypt.Staging || len(cfg.Server.LetsEncrypt.Domains) != 2 {
		t.Fatalf("partial SSL PATCH status=%d body=%s config=%+v", response.Code, response.Body.String(), cfg.Server.LetsEncrypt)
	}
	unknown := httptest.NewRecorder()
	handler.ServeHTTP(unknown, httptest.NewRequest(http.MethodPatch, "/ssl", strings.NewReader(`{"private_key":"secret"}`)))
	if unknown.Code != http.StatusBadRequest || cfg.Server.LetsEncrypt.Staging != true {
		t.Fatalf("unknown SSL field status=%d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestAdminSSLPageListsLegoProvidersAndNeverDisplaysDNSSecrets(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.Server.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "must-not-leak"}
	cfg.Server.LetsEncrypt.DNSProvider = "cloudflare"
	page := protectedAdminPage(cfg, db, AdminSSLPage(cfg, db, server.Assets, &sslRuntimeStub{}))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/ssl?lang=ar", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	expectedExpiry := i18n.FormatTimeForRequest(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), "ar", cfg.Server.Timezone, false)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expectedExpiry) || !strings.Contains(response.Body.String(), `lang="ar" dir="rtl"`) || !strings.Contains(response.Body.String(), "حالة الشهادة") || !strings.Contains(response.Body.String(), `id="navigation"`) || !strings.Contains(response.Body.String(), `value="cloudflare"`) || !strings.Contains(response.Body.String(), `name="dns_credential_CF_DNS_API_TOKEN"`) || strings.Contains(response.Body.String(), "must-not-leak") || strings.Contains(response.Body.String(), "<script>") {
		t.Fatalf("SSL page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminSSLAPIRejectsInvalidDNSProviderWithoutLeakingValues(t *testing.T) {
	db, cfg, _, _ := newAdminPageFlow(t)
	cfg.ConfigDir = t.TempDir()
	cfg.Server.LetsEncrypt.Enabled = true
	cfg.Server.LetsEncrypt.Email = "ops@example.test"
	cfg.Server.LetsEncrypt.Challenge = "dns-01"
	cfg.Server.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.LetsEncrypt.Domains = []string{"registry.example.com"}
	cfg.Server.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "private-value"}
	runtime := &sslRuntimeStub{validationErr: errors.New("missing CF_DNS_API_TOKEN for private-value")}
	request := httptest.NewRequest(http.MethodPatch, "/ssl", strings.NewReader(`{"letsencrypt":{"staging":true}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	AdminSSLAPI(cfg, db, runtime).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"variable": "CF_DNS_API_TOKEN"`) || strings.Contains(response.Body.String(), "private-value") || cfg.Server.LetsEncrypt.Staging {
		t.Fatalf("invalid DNS provider response status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminDNSCredentialsAPIIsWriteOnlyAndEncryptsUpdates(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := admin.SetPassword("correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AppSecret{}); err != nil {
		t.Fatal(err)
	}
	validatedAt := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if err := model.SetDNSCredentialsValidatedAt(db, &validatedAt); err != nil {
		t.Fatal(err)
	}
	cfg.ConfigDir = t.TempDir()
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	if err := os.WriteFile(filepath.Join(cfg.ConfigDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+cfg.Security.EncryptionKey+"\n    encryption_key_version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Server.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.Server.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "old-secret"}
	handler := middleware.AdminAuthenticate(cfg, db)(AdminDNSCredentialsAPI(cfg, db, &sslRuntimeStub{validationErr: errors.New("missing CF_API_EMAIL")}))
	response := httptest.NewRecorder()
	get := httptest.NewRequest(http.MethodGet, "/ssl/dns-credentials", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	handler.ServeHTTP(response, get)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "old-secret") || !strings.Contains(response.Body.String(), `"CF_DNS_API_TOKEN"`) || !strings.Contains(response.Body.String(), `"set": true`) {
		t.Fatalf("DNS credential status response leaked or omitted fields: %d %s", response.Code, response.Body.String())
	}
	request := httptest.NewRequest(http.MethodPatch, "/ssl/dns-credentials", strings.NewReader(`{"credentials":{"CF_DNS_API_TOKEN":"new-secret","NEW_PROVIDER_TOKEN":"value"},"current_password":"correct-horse-battery"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var updateResult struct {
		Data struct {
			Warnings []string `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &updateResult); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "new-secret") || len(updateResult.Data.Warnings) != 1 || updateResult.Data.Warnings[0] != "CF_API_EMAIL" {
		t.Fatalf("DNS credential update status=%d body=%s", response.Code, response.Body.String())
	}
	if cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "new-secret" || cfg.Server.LetsEncrypt.DNSCredentials["NEW_PROVIDER_TOKEN"] != "value" {
		t.Fatalf("DNS credential update was not applied: %#v", cfg.Server.LetsEncrypt.DNSCredentials)
	}
	if validatedAt, err := model.DNSCredentialsValidatedAt(db); err != nil || validatedAt != nil {
		t.Fatalf("DNS credential update did not clear validation time: %v %v", validatedAt, err)
	}
	secretFile, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "secrets.yml"))
	if err != nil || strings.Contains(string(secretFile), "new-secret") || !strings.Contains(string(secretFile), "enc:v1:") {
		t.Fatalf("DNS credentials were not stored encrypted: %v", err)
	}
	var audit model.AuditLog
	if err := db.Where("action = ?", "config.updated").First(&audit).Error; err != nil || strings.Contains(audit.Description, "new-secret") || !strings.Contains(audit.Description, "NEW_PROVIDER_TOKEN") {
		t.Fatalf("DNS credential audit record is unsafe or missing: %+v err=%v", audit, err)
	}
}

func TestAdminDNSCredentialsAPIRequiresProviderAndRejectsInvalidNames(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := admin.SetPassword("correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(&admin).Error; err != nil {
		t.Fatal(err)
	}
	handler := middleware.AdminAuthenticate(cfg, db)(AdminDNSCredentialsAPI(cfg, db, &sslRuntimeStub{}))
	request := httptest.NewRequest(http.MethodPatch, "/ssl/dns-credentials", strings.NewReader(`{"credentials":{},"current_password":"correct-horse-battery"}`))
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing provider status=%d body=%s", response.Code, response.Body.String())
	}
	cfg.Server.LetsEncrypt.DNSProvider = "cloudflare"
	cfg.ConfigDir = t.TempDir()
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	request = httptest.NewRequest(http.MethodPatch, "/ssl/dns-credentials", strings.NewReader(`{"credentials":{"bad-name":"secret"},"current_password":"correct-horse-battery"}`))
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || strings.Contains(response.Body.String(), "secret") {
		t.Fatalf("invalid credential name status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminSSLRenewalAPIRequiresAppManagedCertificate(t *testing.T) {
	runtime := &sslRuntimeStub{managed: false}
	handler := AdminSSLRenewalAPI(nil, runtime)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/ssl/renew", nil))
	if response.Code != http.StatusConflict || runtime.called != 0 {
		t.Fatalf("system-managed renewal status=%d calls=%d body=%s", response.Code, runtime.called, response.Body.String())
	}
	runtime.managed = true
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/ssl/renew", nil))
	if response.Code != http.StatusOK || runtime.called != 1 || !strings.Contains(response.Body.String(), "2030-01-02T03:04:05Z") {
		t.Fatalf("app-managed renewal status=%d calls=%d body=%s", response.Code, runtime.called, response.Body.String())
	}
}

func TestDNSCredentialFormRejectsDuplicatesAndPreservesEquals(t *testing.T) {
	credentials, err := parseDNSCredentialForm("TOKEN=abc=123\nREGION=us-east-1")
	if err != nil || credentials["TOKEN"] != "abc=123" {
		t.Fatalf("credential parse result=%v error=%v", credentials, err)
	}
	if _, err := parseDNSCredentialForm("TOKEN=first\nTOKEN=second"); err == nil {
		t.Fatal("duplicate credential name was accepted")
	}
}

func TestSSLProviderCredentialHintsAreProviderSpecific(t *testing.T) {
	fields, generic := providerCredentialNames("rfc2136")
	if generic || strings.Join(fields, ",") != "DNSUPDATE_NAMESERVER,DNSUPDATE_TSIG_KEY,DNSUPDATE_TSIG_SECRET,DNSUPDATE_TSIG_ALGORITHM" {
		t.Fatalf("RFC 2136 field hints = %v, generic=%v", fields, generic)
	}
	fields, generic = providerCredentialNames("unlisted-provider")
	if !generic || len(fields) != 0 {
		t.Fatalf("generic provider form fields = %v, generic=%v", fields, generic)
	}
	if got := missingDNSVariable("missing CF_DNS_API_TOKEN for private-value"); got != "CF_DNS_API_TOKEN" {
		t.Fatalf("extracted environment variable name = %q", got)
	}
}

func TestAdminSSLWebActionEncryptsAndAppliesProviderCredentials(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := admin.SetPassword("correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	if err := db.Save(&admin).Error; err != nil {
		t.Fatal(err)
	}
	cfg.ConfigDir = t.TempDir()
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	cfg.Security.EncryptionKey = key
	if err := os.WriteFile(filepath.Join(cfg.ConfigDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+key+"\n    encryption_key_version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	form := "enabled=true&letsencrypt_enabled=true&email=ops%40example.test&challenge=dns-01&provider=cloudflare&domains=registry.example.com&min_version=TLS1.2&dns_credential_CF_DNS_API_TOKEN=token-value&current_password=correct-horse-battery"
	request := httptest.NewRequest(http.MethodPost, "/server/administration/ssl", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	middleware.AdminAuthenticate(cfg, db)(AdminSSLWebAction(cfg, &sslRuntimeStub{}, db)).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "token-value" {
		t.Fatalf("SSL web save status=%d location=%q credentials=%v", response.Code, response.Header().Get("Location"), cfg.Server.LetsEncrypt.DNSCredentials)
	}
	secretFile, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretFile), "token-value") || !strings.Contains(string(secretFile), "enc:v1:") {
		t.Fatal("SSL web action did not encrypt DNS credentials at rest")
	}
}

func TestAdminSSLWebActionRejectsInvalidBoolean(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/ssl", strings.NewReader("enabled=maybe"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	AdminSSLWebAction(cfg, &sslRuntimeStub{}).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid SSL boolean status=%d body=%q", response.Code, response.Body.String())
	}
}

var _ sslRuntime = (*sslRuntimeStub)(nil)
