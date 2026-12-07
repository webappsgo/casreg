package handler

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestGeneratedSetupPasswordMeetsConfiguredPolicy(t *testing.T) {
	policy := model.PasswordPolicy{MinLength: 40, RequireUppercase: true, RequireLowercase: true, RequireNumber: true, RequireSpecial: true}
	password, err := generateSetupPasswordForPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := model.ValidatePasswordPolicy(password, policy); err != nil {
		t.Fatalf("generated setup password did not meet policy: %v", err)
	}
}

func TestSetupWebActionRejectsInvalidBoolean(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPost, "/server/setup/complete", strings.NewReader("enable_2fa=maybe"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	ServerAdminSetupWebAction(cfg, nil, server.Assets, "complete").ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid setup boolean status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestInitialSetupPageUsesApplicationAndLanguageMetadata(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:initial-setup-page-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerSetupProgress{}); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "setup_token.txt"), []byte("pending"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir, Application: config.ApplicationConfig{Name: "Registry Example"}, Server: config.ServerConfig{AdminPath: "control"}, I18n: config.I18nConfig{DefaultLanguage: "en"}}
	response := httptest.NewRecorder()
	ServerAdminSetup(cfg, db, server.Assets).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/control/setup", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `<html lang="en" dir="ltr"`) || !strings.Contains(body, "Initial setup · Registry Example") || !strings.Contains(body, "Registry Example · first-run setup") {
		t.Fatalf("initial setup response status=%d body=%s", response.Code, body)
	}
}

func TestSetupCertificatePathRejectsEscapingAndResolvesPrivateFiles(t *testing.T) {
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	localDir := filepath.Join(sslDir, "local")
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, "fullchain.pem"), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := setupCertificatePath(configDir, "../../outside.pem"); err == nil {
		t.Fatal("accepted a certificate path outside the ssl directory")
	}
	path, err := setupCertificatePath(configDir, "local/fullchain.pem")
	if err != nil || path != filepath.Join(localDir, "fullchain.pem") {
		t.Fatalf("certificate path = %q, err=%v", path, err)
	}
	if err := os.Symlink(filepath.Join(configDir, "outside.pem"), filepath.Join(localDir, "outside.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := setupCertificatePath(configDir, "local/outside.pem"); err == nil {
		t.Fatal("accepted a certificate symlink outside the ssl directory")
	}
}

func TestSetupServicesPersistHTTPSConfiguration(t *testing.T) {
	configDir := t.TempDir()
	progress := model.ServerSetupProgress{Mode: "production", Domain: "https://registry.example.com", Timezone: "UTC"}
	settings := map[string]any{"server": map[string]any{
		"ssl": map[string]any{"enabled": true, "letsencrypt": map[string]any{
			"enabled": true, "email": "admin@example.test", "challenge": "http-01",
		}},
	}}
	if err := writeSetupSettings(configDir, progress, settings); err != nil {
		t.Fatal(err)
	}
	serverFile, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"ssl:", "enabled: true", "email: admin@example.test", "challenge: http-01"} {
		if !strings.Contains(string(serverFile), expected) {
			t.Errorf("server.yml missing %q: %s", expected, serverFile)
		}
	}
	if strings.Contains(string(serverFile), "public_origin:") || !strings.Contains(string(serverFile), "fqdn: registry.example.com") {
		t.Fatalf("setup domain must remain a reference FQDN, not override the public origin: %s", serverFile)
	}
}

func TestSetupOriginStoresValidatedFQDN(t *testing.T) {
	for _, test := range []struct {
		value string
		mode  string
		want  string
		valid bool
	}{
		{value: "registry.example.com", mode: "production", want: "registry.example.com", valid: true},
		{value: "https://registry.example.com/", mode: "production", want: "registry.example.com", valid: true},
		{value: "localhost", mode: "production"},
		{value: "localhost", mode: "development", want: "localhost", valid: true},
		{value: "https://127.0.0.1", mode: "development"},
	} {
		got, err := setupOrigin(test.value, test.mode)
		if (err == nil) != test.valid || got != test.want {
			t.Errorf("setupOrigin(%q, %q) = %q, %v; want %q valid=%t", test.value, test.mode, got, err, test.want, test.valid)
		}
	}
}

func TestSetupServicesActionEnablesLetsEncryptAndMultiUser(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:setup-services-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerSetupProgress{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ServerSetupProgress{ID: setupProgressID, Step: 5}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir()}
	result, status, code, message := runSetupAction(cfg, db, "services", setupInput{
		TLSConfigured: config.Bool(true), TLSLetsEncrypt: config.Bool(true), TLSLetsEncryptEmail: "admin@example.test",
		TLSChallenge: "http-01", MultiUserEnabled: config.Bool(true),
	}, nil)
	if code != "" || status != http.StatusOK {
		t.Fatalf("setup services failed: status=%d code=%s message=%s", status, code, message)
	}
	if result["step"] != 6 || !cfg.Server.SSLEnabled || !cfg.Server.LetsEncrypt.Enabled || !cfg.Users.Enabled {
		t.Fatalf("setup services were not applied: result=%#v cfg=%+v", result, cfg)
	}
	serverFile, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: true", "email: admin@example.test", "challenge: http-01"} {
		if !strings.Contains(string(serverFile), expected) {
			t.Errorf("server.yml missing %q: %s", expected, serverFile)
		}
	}
}

func TestSetupAPIRequiresBearerAndDisclosesGeneratedPasswordOnce(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:setup-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.User{}, &model.EmailVerification{}, &model.ServerSetupProgress{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{AdminPath: "administration"}}
	setupToken, err := model.EnsureSetupToken(db, cfg.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	router := chi.NewRouter()
	router.Get("/setup", ServerAdminSetupAPI(cfg, db))
	router.Post("/setup/verify", ServerAdminSetupVerify(cfg, db))
	router.Post("/setup/account", ServerAdminSetupAPIAction(cfg, db, "account"))

	unauthorized := httptest.NewRecorder()
	router.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/setup", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("setup API without Bearer token returned HTTP %d", unauthorized.Code)
	}

	verify := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/setup/verify", strings.NewReader(`{}`))
		request.Header.Set("Authorization", "bEaReR "+setupToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	first := verify()
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"generated_password"`) {
		t.Fatalf("first setup verification response status=%d body=%s", first.Code, first.Body.String())
	}
	second := verify()
	if second.Code != http.StatusOK || strings.Contains(second.Body.String(), `"generated_password"`) {
		t.Fatalf("generated password was disclosed again: status=%d body=%s", second.Code, second.Body.String())
	}

	bodyToken := httptest.NewRequest(http.MethodPost, "/setup/account", strings.NewReader(`{"setup_token":"`+setupToken+`","username":"primary-admin","email":"primary@example.test","password":"`+password+`","password_confirm":"`+password+`"}`))
	bodyToken.Header.Set("Authorization", "Bearer "+setupToken)
	bodyToken.Header.Set("Content-Type", "application/json")
	bodyTokenResponse := httptest.NewRecorder()
	router.ServeHTTP(bodyTokenResponse, bodyToken)
	if bodyTokenResponse.Code != http.StatusBadRequest {
		t.Fatalf("setup API accepted a body token: status=%d body=%s", bodyTokenResponse.Code, bodyTokenResponse.Body.String())
	}

	account := httptest.NewRequest(http.MethodPost, "/setup/account", strings.NewReader(`{"username":"primary-admin","email":"primary@example.test","password":"`+password+`","password_confirm":"`+password+`"}`))
	account.Header.Set("Authorization", "Bearer "+setupToken)
	account.Header.Set("Content-Type", "application/json")
	accountResponse := httptest.NewRecorder()
	router.ServeHTTP(accountResponse, account)
	if accountResponse.Code != http.StatusOK || !strings.Contains(accountResponse.Body.String(), `"step": 2`) {
		t.Fatalf("setup account API action status=%d body=%s", accountResponse.Code, accountResponse.Body.String())
	}
}

func TestSetupTOTPAPIRequiresRecoveryKeyAcknowledgement(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:setup-totp-api-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db = db.Set("casreg:encryption_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerSetupProgress{}, &model.AppSecret{}, &model.TOTPSecret{}, &model.TOTPEnrollment{}, &model.TOTPRecoveryKey{}, &model.RecoveryKey{}, &model.RecoveryAcknowledgement{}, &model.Passkey{}, &model.PasskeyChallenge{}, &model.PendingPasskey{}, &model.WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	db = db.Session(&gorm.Session{NewDB: true})
	cfg := &config.Config{ConfigDir: t.TempDir(), Application: config.ApplicationConfig{Name: "casreg"}}
	token, err := model.EnsureSetupToken(db, cfg.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	db = db.Session(&gorm.Session{NewDB: true})
	admin := model.ServerAdmin{Username: "primary-admin", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	db = db.Session(&gorm.Session{NewDB: true})
	if err := db.Create(&model.ServerSetupProgress{ID: setupProgressID, Step: 4, AdminID: admin.ID}).Error; err != nil {
		t.Fatal(err)
	}
	db = db.Session(&gorm.Session{NewDB: true})
	router := chi.NewRouter()
	for _, action := range []string{"setup", "verify", "recovery-keys/ack"} {
		router.Post("/api/v1/server/administration/setup/totp/"+action, ServerAdminSetupTOTP(cfg, db, server.Assets, action))
	}
	request := func(action, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/"+action, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	started := request("setup", `{}`)
	var startResponse struct {
		Data struct {
			Secret string `json:"secret"`
			QRCode string `json:"qr_code"`
		} `json:"data"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &startResponse) != nil || startResponse.Data.Secret == "" || startResponse.Data.QRCode == "" {
		t.Fatalf("TOTP setup response status=%d body=%s", started.Code, started.Body.String())
	}
	verified := request("verify", `{"code":"`+setupTestTOTPCode(startResponse.Data.Secret, time.Now())+`"}`)
	var verifyResponse struct {
		Data struct {
			Keys []string `json:"recovery_keys"`
			ID   string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if verified.Code != http.StatusOK || json.Unmarshal(verified.Body.Bytes(), &verifyResponse) != nil || len(verifyResponse.Data.Keys) != 10 || verifyResponse.Data.ID == "" {
		t.Fatalf("TOTP verify response status=%d body=%s", verified.Code, verified.Body.String())
	}
	if request("recovery-keys/ack", `{"acknowledgement_id":"`+verifyResponse.Data.ID+`","acknowledged":false}`).Code != http.StatusConflict {
		t.Fatal("TOTP activated without explicit recovery key acknowledgement")
	}
	ackBody, _ := json.Marshal(map[string]any{"acknowledgement_id": verifyResponse.Data.ID, "acknowledged": true})
	if response := request("recovery-keys/ack", string(ackBody)); response.Code != http.StatusOK {
		t.Fatalf("acknowledge recovery keys status=%d body=%s", response.Code, response.Body.String())
	}
	if !model.VerifyTOTPSecret(db, "server_admin", admin.ID, setupTestTOTPCode(startResponse.Data.Secret, time.Now())) {
		t.Fatal("TOTP was not enabled after recovery key acknowledgement")
	}
	if request("recovery-keys/ack", string(ackBody)).Code != http.StatusConflict {
		t.Fatal("TOTP acknowledgement ID could be replayed")
	}
}

func setupTestTOTPCode(secret string, now time.Time) string {
	decoded, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, decoded)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[offset])&0x7f)<<24 | uint32(digest[offset+1])<<16 | uint32(digest[offset+2])<<8 | uint32(digest[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}
