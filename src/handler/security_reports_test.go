package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitykey"
	"gorm.io/gorm"
)

func TestCreateSecurityReportEncryptsSensitiveFieldsAndIssuesOneTimeStatusToken(t *testing.T) {
	db := securityReportTestDB(t)
	key := []byte("01234567890123456789012345678901")
	cfg := &config.Config{
		Application: config.ApplicationConfig{Name: "casreg"},
		Security:    config.SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)},
		Server:      config.ServerConfig{PublicOrigin: "https://registry.example.com", APIVersion: "v1"},
		Version:     "1.2.3",
		CommitID:    "abc1234",
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	window := now.Unix() / securityIDWindowSeconds
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/contact/security", nil)
	request.Header.Set("User-Agent", "security-research-client/1.0")
	values := map[string]string{
		"type": "security", "security_id": securityIDForWindow(secret, window),
		"name": "Researcher Name", "email": "researcher@example.test", "researcher_gpg": "PUBLIC-KEY-MATERIAL",
		"severity": "high", "affected_component": "image manifest API", "vulnerability_summary": "Private vulnerability summary",
		"steps_to_reproduce": "Private reproduction steps", "captcha_answer": "captcha-secret", "g-recaptcha-response": "provider-secret",
		"credit_preference": "handle", "credit_handle": "researcher-handle",
	}
	trackingID, statusURL, acknowledged, err := createSecurityReport(cfg, db, values, request)
	if err != nil {
		t.Fatalf("create security report: %v", err)
	}
	if acknowledged {
		t.Fatal("report was marked acknowledged without SMTP")
	}
	if !strings.HasPrefix(trackingID, "sec_") || len(trackingID) != 20 {
		t.Fatalf("tracking ID = %q", trackingID)
	}
	parsedURL, err := url.Parse(statusURL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host != "registry.example.com" || parsedURL.Path != "/server/security/report/"+trackingID || parsedURL.Query().Get("token") == "" {
		t.Fatalf("status URL = %q, error = %v", statusURL, err)
	}
	var report model.SecurityReport
	if err := db.First(&report, "tracking_id = ?", trackingID).Error; err != nil {
		t.Fatalf("report not persisted: %v", err)
	}
	if report.Status != "received" || report.BodyAlg != "aes-256-gcm" || report.CreditPref != "handle" || report.CreditName == nil || *report.CreditName != "researcher-handle" {
		t.Fatalf("report metadata = %+v", report)
	}
	for _, plaintext := range []string{"Private vulnerability summary", "Private reproduction steps", "Researcher Name", "researcher@example.test", "PUBLIC-KEY-MATERIAL", "captcha-secret", "provider-secret"} {
		if strings.Contains(string(report.BodyEnc), plaintext) || strings.Contains(string(report.ContactEnc), plaintext) {
			t.Fatalf("persisted ciphertext contains plaintext %q", plaintext)
		}
	}
	body, contact, err := decryptSecurityReport(cfg, db, report)
	if err != nil {
		t.Fatalf("decrypt report: %v", err)
	}
	if body["vulnerability_summary"] != "Private vulnerability summary" || body["steps_to_reproduce"] != "Private reproduction steps" || body["request_user_agent"] != "security-research-client/1.0" {
		t.Fatalf("decrypted report body = %#v", body)
	}
	for _, privateField := range []string{"name", "email", "researcher_gpg", "security_id", "captcha_answer", "g-recaptcha-response"} {
		if _, present := body[privateField]; present {
			t.Errorf("report body contains separately stored/excluded field %q", privateField)
		}
	}
	if contact["name"] != "Researcher Name" || contact["email"] != "researcher@example.test" || contact["researcher_gpg"] != "PUBLIC-KEY-MATERIAL" {
		t.Fatalf("decrypted contact = %#v", contact)
	}
	statusToken := parsedURL.Query().Get("token")
	tokenDigest := sha256.Sum256([]byte(statusToken))
	if report.TokenHash != hex.EncodeToString(tokenDigest[:]) || strings.Contains(report.TokenHash, statusToken) {
		t.Fatal("status token was not stored as a one-way SHA-256 digest")
	}
}

func TestCreateSecurityReportRejectsInvalidKeyAndExpiredSecurityID(t *testing.T) {
	db := securityReportTestDB(t)
	validID := "0000000000000000"
	request := httptest.NewRequest(http.MethodPost, "http://registry.example.com/contact", nil)
	values := map[string]string{"security_id": validID}
	if _, _, _, err := createSecurityReport(&config.Config{}, db, values, request); err == nil || !strings.Contains(err.Error(), "encryption key") {
		t.Fatalf("missing encryption key error = %v", err)
	}
	cfg := &config.Config{Security: config.SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))}}
	values["security_id"] = "expired-invalid-id"
	if _, _, _, err := createSecurityReport(cfg, db, values, request); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("invalid security ID error = %v", err)
	}
	var count int64
	if err := db.Model(&model.SecurityReport{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("invalid submissions persisted %d reports, error=%v", count, err)
	}
}

func TestCreateSecurityReportUsesProjectPGPKeyWhenConfigured(t *testing.T) {
	db := securityReportTestDB(t)
	key := []byte("01234567890123456789012345678901")
	cfg := &config.Config{
		Application: config.ApplicationConfig{Name: "casreg"},
		Security:    config.SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)},
		Server:      config.ServerConfig{PublicOrigin: "https://registry.example.com", APIVersion: "v1"},
		ConfigDir:   t.TempDir(),
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	manager, err := securitykey.NewManager(cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate(time.Now().UTC()); err != nil {
		t.Fatalf("generate report key: %v", err)
	}
	now := time.Now().UTC()
	window := now.Unix() / securityIDWindowSeconds
	values := map[string]string{
		"security_id": securityIDForWindow(secret, window), "name": "Researcher",
		"email": "researcher@example.test", "severity": "high",
		"affected_component": "API", "vulnerability_summary": "Private report content",
	}
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/contact/security", nil)
	trackingID, _, _, err := createSecurityReport(cfg, db, values, request)
	if err != nil {
		t.Fatalf("create PGP-encrypted report: %v", err)
	}
	var report model.SecurityReport
	if err := db.First(&report, "tracking_id = ?", trackingID).Error; err != nil {
		t.Fatal(err)
	}
	if report.BodyAlg != "pgp" {
		t.Fatalf("body algorithm = %q, want pgp", report.BodyAlg)
	}
	if strings.Contains(string(report.BodyEnc), "Private report content") {
		t.Fatal("PGP-encrypted report persisted plaintext")
	}
	body, contact, err := decryptSecurityReport(cfg, db, report)
	if err != nil {
		t.Fatalf("decrypt PGP report: %v", err)
	}
	if body["vulnerability_summary"] != "Private report content" || contact["email"] != "researcher@example.test" {
		t.Fatalf("decrypted report = body %#v, contact %#v", body, contact)
	}
}

func securityReportTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := "file:security-report-submit-" + strings.ReplaceAll(t.Name(), "/", "-") + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AppSecret{}, &model.SecurityReport{}, &model.SecurityKeypair{}); err != nil {
		t.Fatal(err)
	}
	return db
}
