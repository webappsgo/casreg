package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminAuthProviderReadsRedactCredentials(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "work", DisplayName: "Work", ClientSecret: "client-secret"}}
	cfg.Auth.LDAP.Providers = []config.LDAPProviderConfig{{Name: "directory", BindPassword: "bind-secret"}}
	cfg.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "sso", SPPrivateKeyPEM: "private-key"}}

	for _, test := range []struct{ family, secret, configured string }{
		{"oidc", "client-secret", "client_secret_configured"},
		{"ldap", "bind-secret", "bind_password_configured"},
		{"saml", "private-key", "sp_private_key_pem_configured"},
	} {
		response := httptest.NewRecorder()
		AdminAuthProvidersAPI(cfg, test.family, "list")(response, httptest.NewRequest(http.MethodGet, "/", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s list status=%d body=%s", test.family, response.Code, response.Body.String())
		}
		body := response.Body.String()
		if strings.Contains(body, test.secret) || !strings.Contains(body, `"`+test.configured+`": true`) {
			t.Errorf("%s list did not safely represent configured credentials: %s", test.family, body)
		}
	}
}

func TestExternalAuthProviderHelpersAndLDAPDiagnosticsFailClosed(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"http://localhost:8080", true}, {"http://127.0.0.1:8080", true},
		{"http://192.0.2.1", false}, {"https://localhost", false},
	} {
		parsed, err := url.Parse(test.value)
		if err != nil || isLoopbackURL(parsed) != test.want {
			t.Errorf("isLoopbackURL(%q) = %t, %v", test.value, isLoopbackURL(parsed), err)
		}
	}
	if isLoopbackURL(nil) {
		t.Fatal("nil callback URL was treated as loopback")
	}
	if !isProviderSecretField("client_secret") || !isProviderSecretField("bind_password") || !isProviderSecretField("sp_private_key_pem") || isProviderSecretField("client_id") {
		t.Fatal("external provider secret field classification is incorrect")
	}
	if got := authProviderMap(config.OIDCProviderConfig{Name: "work"}); got["Name"] != "work" {
		t.Fatalf("provider map = %#v", got)
	}
	if !providerRevokeSessionsOnDelete("oidc", []any{map[string]any{"name": "work"}}, "work") || providerRevokeSessionsOnDelete("ldap", []any{map[string]any{"name": "work"}}, "work") || providerRevokeSessionsOnDelete("oidc", []any{map[string]any{"name": "work", "revoke_sessions_on_delete": false}}, "work") || providerRevokeSessionsOnDelete("oidc", nil, "missing") {
		t.Fatal("provider session revocation defaults are incorrect")
	}
	result, err := testLDAPProvider(context.Background(), config.LDAPProviderConfig{Name: "directory", Server: "invalid", FailoverServers: []string{"ldap://127.0.0.1:1"}, TLSMode: "none", ConnectTimeout: "1ms"})
	if err == nil || result["bind_result"] != false || result["provider"] != "directory" {
		t.Fatalf("LDAP diagnostics result=%#v error=%v", result, err)
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	file, err := writer.CreateFormFile("certificate", "certificate.pem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("certificate-data")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/upload", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	if got := readMultipartText(request, "certificate"); got != "certificate-data" {
		t.Fatalf("multipart text = %q", got)
	}
}

func TestPersistSAMLKeyPairUsesPrivateProviderFiles(t *testing.T) {
	configDir := t.TempDir()
	certificate, privateKey := []byte("certificate"), []byte("private-key")
	certificatePath, privateKeyPath, err := persistSAMLKeyPair(configDir, "work-idp", certificate, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	for path, expected := range map[string][]byte{certificatePath: certificate, privateKeyPath: privateKey} {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(contents) != string(expected) {
			t.Errorf("%s contents = %q, want %q", path, contents, expected)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("stat %s: %v", path, err)
		} else if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", path, info.Mode().Perm())
		}
	}
	if filepath.Dir(certificatePath) != filepath.Join(configDir, "saml") {
		t.Fatalf("certificate path escaped SAML directory: %s", certificatePath)
	}
	if _, _, err := persistSAMLKeyPair(configDir, "../outside", certificate, privateKey); err == nil {
		t.Fatal("path traversal provider name was accepted")
	}
}

func TestAdminAuthProviderDiagnosticsReturnNotFoundForMissingProvider(t *testing.T) {
	cfg := &config.Config{}
	for _, test := range []struct {
		action, method string
		status         int
	}{
		{"test", http.MethodPost, http.StatusNotFound}, {"metadata", http.MethodGet, http.StatusServiceUnavailable}, {"certificate", http.MethodPost, http.StatusNotFound},
	} {
		response := httptest.NewRecorder()
		AdminAuthProvidersAPI(cfg, "saml", test.action)(response, httptest.NewRequest(test.method, "/", nil))
		if response.Code != test.status {
			t.Errorf("%s status=%d body=%s", test.action, response.Code, response.Body.String())
		}
	}
}

func TestAdminAuthProviderCreatePersistsAndRedactsSecret(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: dir}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"work","issuer":"https://issuer.example.com","client_id":"client","client_secret":"secret"}`))
	response := httptest.NewRecorder()
	AdminAuthProvidersAPI(cfg, "oidc", "create")(response, request)
	if response.Code != http.StatusCreated || strings.Contains(response.Body.String(), `"client_secret":"secret"`) || len(cfg.Auth.OIDC.Providers) != 1 || cfg.Auth.OIDC.Providers[0].ClientSecret != "secret" {
		t.Fatalf("create status=%d body=%s providers=%+v", response.Code, response.Body.String(), cfg.Auth.OIDC.Providers)
	}
}

func TestAdminAuthProviderDetailUsesNamedProvider(t *testing.T) {
	cfg := &config.Config{}
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "work", ClientID: "client-id"}}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("provider", "work")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	AdminAuthProvidersAPI(cfg, "oidc", "get")(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"client_id": "client-id"`) {
		t.Fatalf("provider detail status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminAuthSettingsExposePolicyWithoutSecrets(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Password.MinLength = 12
	cfg.Auth.OIDC.Providers = []config.OIDCProviderConfig{{Name: "work", ClientSecret: "client-secret"}}
	response := httptest.NewRecorder()
	AdminAuthSettingsAPI(cfg)(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"min_length": 12`) || strings.Contains(response.Body.String(), "client-secret") {
		t.Fatalf("auth settings status=%d body=%s", response.Code, response.Body.String())
	}
	patch := httptest.NewRecorder()
	AdminAuthSettingsAPI(cfg)(patch, httptest.NewRequest(http.MethodPatch, "/", nil))
	if patch.Code != http.StatusBadRequest {
		t.Fatalf("PATCH status=%d body=%s", patch.Code, patch.Body.String())
	}
}

func TestValidateSAMLPEMKeyPair(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp.example.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp.example.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := validateSAMLPEMKeyPair(certificatePEM, keyPEM); err != nil {
		t.Fatalf("matching pair rejected: %v", err)
	}
	wrongKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(other)})
	if err := validateSAMLPEMKeyPair(certificatePEM, wrongKeyPEM); err == nil {
		t.Fatal("mismatched certificate and key were accepted")
	}
}

func TestAdminAuthSettingsPatchPersistsPartialPasswordPolicy(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: dir}
	cfg.Security.Password = config.PasswordPolicyConfig{MinLength: 10, RequireLowercase: true}
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"password_policy":{"min_length":14}}`))
	response := httptest.NewRecorder()
	AdminAuthSettingsAPI(cfg)(response, request)
	if response.Code != http.StatusOK || cfg.Security.Password.MinLength != 14 || !cfg.Security.Password.RequireLowercase {
		t.Fatalf("PATCH status=%d body=%s policy=%+v", response.Code, response.Body.String(), cfg.Security.Password)
	}
}

func TestDeleteExternalProviderRevokesOnlyMatchingExternalSessions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AdminSession{}, &model.UserSession{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	adminSessions := []model.AdminSession{
		{AdminID: 1, TokenHash: model.HashSessionToken("oidc"), Source: "oidc:work", ExpiresAt: now.Add(time.Hour)},
		{AdminID: 1, TokenHash: model.HashSessionToken("local"), Source: "local", ExpiresAt: now.Add(time.Hour)},
	}
	userSessions := []model.UserSession{
		{UserID: 1, TokenHash: model.HashSessionToken("user-oidc"), Source: "oidc:work", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
		{UserID: 1, TokenHash: model.HashSessionToken("user-local"), Source: "local", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	if err := db.Create(&adminSessions).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&userSessions).Error; err != nil {
		t.Fatal(err)
	}
	if err := revokeExternalProviderSessions(db, "oidc:work"); err != nil {
		t.Fatal(err)
	}
	var activeAdmins, revokedUsers int64
	if err := db.Model(&model.AdminSession{}).Where("source = ?", "oidc:work").Count(&activeAdmins).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.UserSession{}).Where("source = ? AND revoked_at IS NOT NULL", "oidc:work").Count(&revokedUsers).Error; err != nil {
		t.Fatal(err)
	}
	if activeAdmins != 0 || revokedUsers != 1 {
		t.Fatalf("external session counts: admins=%d revoked users=%d", activeAdmins, revokedUsers)
	}
	var localAdmin, localUser int64
	_ = db.Model(&model.AdminSession{}).Where("source = ?", "local").Count(&localAdmin).Error
	_ = db.Model(&model.UserSession{}).Where("source = ? AND revoked_at IS NULL", "local").Count(&localUser).Error
	if localAdmin != 1 || localUser != 1 {
		t.Fatalf("local sessions changed: admins=%d users=%d", localAdmin, localUser)
	}
}
