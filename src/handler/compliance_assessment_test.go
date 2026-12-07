package handler

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAssessComplianceScoresEnabledStandardsAndExcludesOperatorControls(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:compliance-assessment-score?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}, &model.UserConsent{}, &model.PrivacyDataRequest{}, &model.User{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Compliance: config.ComplianceConfig{GDPR: true, ISO27001: true},
		Users:      config.UsersConfig{Enabled: true, RequireEmailVerification: true},
		Privacy:    config.PrivacyConfig{Consent: config.PrivacyConsentConfig{ShowUntilAcknowledged: true, ShowPreferences: true}},
		Contact:    config.ContactConfig{DPO: config.ContactPointConfig{Email: "dpo@example.test"}},
		Security:   config.SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), EncryptionKeyVersion: 1},
		Server:     config.ServerConfig{APIVersion: "v1"},
		Scheduler:  config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{"backup_daily": {Enabled: true}}},
	}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	assessment := AssessCompliance(cfg, db, now)
	if !assessment.GeneratedAt.Equal(now) {
		t.Fatalf("generated_at = %s; want %s", assessment.GeneratedAt, now)
	}
	gdpr := assessment.Standards["gdpr"]
	if gdpr.Score == nil || *gdpr.Score != 100 {
		t.Fatalf("GDPR score = %v; want 100", gdpr.Score)
	}
	if len(gdpr.Findings) != 0 {
		t.Fatalf("GDPR findings = %#v; want none", gdpr.Findings)
	}
	var operatorCount int
	for _, control := range gdpr.Controls {
		if control.Kind == "operator" {
			operatorCount++
			if control.Status != "operator" {
				t.Errorf("operator control %q has status %q", control.ID, control.Status)
			}
		}
	}
	if operatorCount == 0 {
		t.Fatal("GDPR operator controls are missing")
	}
	iso := assessment.Standards["iso27001"]
	if iso.Score == nil || *iso.Score != 75 {
		if iso.Score == nil {
			t.Fatal("ISO 27001 score is missing; want 75")
		}
		t.Fatalf("ISO 27001 score = %d; want 75; controls=%#v", *iso.Score, iso.Controls)
	}
	if len(iso.Findings) != 2 || iso.Findings[0].Severity != "medium" || iso.Findings[1].Severity != "medium" {
		t.Fatalf("ISO 27001 findings = %#v; want two medium findings", iso.Findings)
	}
	if assessment.Scores["gdpr"] != gdpr.Score {
		t.Fatal("score index differs from standard assessment")
	}
}

func TestAssessComplianceDisabledStandardsHaveNullScoreAndNoFindings(t *testing.T) {
	assessment := AssessCompliance(&config.Config{}, nil, time.Time{})
	for standard, result := range assessment.Standards {
		if result.Enabled || result.Score != nil || len(result.Findings) != 0 || assessment.Scores[standard] != nil {
			t.Errorf("disabled standard %q has score/findings: %#v", standard, result)
		}
	}
}

func TestComplianceAssessmentNeverSerializesSecretValues(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	assessment := AssessCompliance(&config.Config{
		Compliance: config.ComplianceConfig{GDPR: true, HIPAA: true},
		Security:   config.SecurityConfig{EncryptionKey: secret, EncryptionKeyVersion: 1},
		Users:      config.UsersConfig{Enabled: true},
	}, nil, time.Now())
	encoded, err := json.Marshal(assessment)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatal("assessment exposed a configured secret")
	}
	if !strings.Contains(string(encoded), `"value_class":"configured_valid_version"`) {
		t.Fatal("assessment omitted safe evidence value class")
	}
}

func TestNormalizeComplianceLabel(t *testing.T) {
	if got, want := normalizeComplianceLabel("Children's data"), "children_s_data"; got != want {
		t.Fatalf("normalized label = %q; want %q", got, want)
	}
}
