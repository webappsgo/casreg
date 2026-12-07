package handler

import (
	"encoding/base64"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type ComplianceAssessment struct {
	GeneratedAt time.Time                           `json:"generated_at"`
	Standards   map[string]ComplianceStandardResult `json:"standards"`
	Scores      map[string]*int                     `json:"scores"`
	Findings    []ComplianceFinding                 `json:"findings"`
}

type ComplianceStandardResult struct {
	Enabled  bool                `json:"enabled"`
	Score    *int                `json:"score"`
	Controls []ComplianceControl `json:"controls"`
	Findings []ComplianceFinding `json:"findings"`
}

type ComplianceControl struct {
	ID          string              `json:"id"`
	Requirement string              `json:"requirement"`
	Kind        string              `json:"kind"`
	Status      string              `json:"status"`
	Evidence    *ComplianceEvidence `json:"evidence,omitempty"`
	Remediation string              `json:"remediation,omitempty"`
}

type ComplianceEvidence struct {
	Key        string `json:"key"`
	ValueClass string `json:"value_class"`
}

type ComplianceFinding struct {
	ControlID   string             `json:"control_id"`
	Standard    string             `json:"standard"`
	Requirement string             `json:"requirement"`
	Status      string             `json:"status"`
	Severity    string             `json:"severity"`
	Evidence    ComplianceEvidence `json:"evidence"`
	Remediation string             `json:"remediation"`
}

type complianceControlDefinition struct {
	standard, label, kind, check, remediation string
}

var complianceControlInventory = []complianceControlDefinition{
	{"gdpr", "Cookie consent", "server", "consent", "/server/privacy: configure consent settings"},
	{"gdpr", "Data export", "server", "data_export", "/users/data/export"},
	{"gdpr", "Data deletion", "server", "data_deletion", "/users/data/delete"},
	{"gdpr", "Consent tracking", "server", "consent_tracking", "compliance.consent_updated audit events"},
	{"gdpr", "Data residency", "operator", "", "Operator procedure; the server has no data residency feature"},
	{"gdpr", "Privacy policy", "server", "privacy_page", "/server/privacy"},
	{"gdpr", "DPO contact", "server", "dpo_contact", "server.contact.dpo.*"},
	{"gdpr", "Breach notification", "operator", "", "Operator procedure; the server provides security audit evidence"},
	{"hipaa", "PHI encryption", "server", "encryption", "server.security.encryption_key"},
	{"hipaa", "Audit trail", "server", "audit_log", "Audit log retention configuration"},
	{"hipaa", "Access controls", "server", "access_control", "Role-based access controls"},
	{"hipaa", "Session timeout", "server", "session_timeout", "Configure a maximum idle session timeout of 15 minutes"},
	{"hipaa", "MFA", "server", "mfa", "Require MFA for every user"},
	{"hipaa", "BAA tracking", "operator", "", "Operator procedure; the server has no BAA tracking feature"},
	{"hipaa", "Breach notification", "operator", "", "Operator procedure; the server provides security audit evidence"},
	{"soc2", "Change management", "operator", "", "Operator procedure; the server has no approval workflow"},
	{"soc2", "Access reviews", "operator", "", "Operator procedure; the server has no review reminders"},
	{"soc2", "Vulnerability management", "server", "cve_update", "Keep the cve_update task enabled"},
	{"soc2", "Incident response", "operator", "", "Operator procedure; the server has no escalation-path feature"},
	{"soc2", "Vendor management", "operator", "", "Operator procedure; the server has no vendor tracking feature"},
	{"soc2", "Availability monitoring", "server", "availability", "/server/healthz and /server/metrics"},
	{"pci_dss", "Cardholder data", "server", "cardholder_data", "Do not store or log cardholder data"},
	{"pci_dss", "Network segmentation", "operator", "", "Operator procedure; the server has no segmentation feature"},
	{"pci_dss", "Password policy", "server", "password_policy", "Configure the PCI-DSS password policy"},
	{"pci_dss", "Session timeout", "server", "session_timeout", "Configure a maximum idle session timeout of 15 minutes"},
	{"pci_dss", "Audit logging", "server", "audit_log", "Configure audit log retention"},
	{"pci_dss", "Vulnerability scanning", "operator", "", "Operator procedure; the server has no quarterly-scan tracking feature"},
	{"pci_dss", "Penetration testing", "operator", "", "Operator procedure; the server has no testing tracker"},
	{"ccpa", "Data disclosure", "server", "data_export", "/users/data/export"},
	{"ccpa", "Opt-out of sale", "server", "data_sale_notice", "server.privacy.data.sold and the CCPA opt-out"},
	{"ccpa", "Right to delete", "server", "data_deletion", "/users/data/delete"},
	{"ccpa", "Non-discrimination", "operator", "", "Operator procedure; the server has no non-discrimination control"},
	{"ccpa", "Privacy notice", "server", "data_sale_notice", "server.privacy.data.sold and /server/privacy"},
	{"ccpa", "Verification", "server", "identity_verification", "Verify identity before data requests"},
	{"ccpa", "Response time", "operator", "", "Operator procedure; the server has no deadline enforcement feature"},
	{"iso27001", "Risk assessment", "operator", "", "Operator procedure; the server has no risk-register feature"},
	{"iso27001", "Asset inventory", "operator", "", "Operator procedure; the server has no asset-register feature"},
	{"iso27001", "Access control", "server", "access_control", "Role-based access controls"},
	{"iso27001", "Cryptography", "server", "cryptography", "Encryption at rest, TLS in transit, and hashed token storage"},
	{"iso27001", "Physical security", "not_applicable", "", ""},
	{"iso27001", "Operations security", "operator", "", "Operator procedure; the server has no operations-security feature"},
	{"iso27001", "Incident management", "operator", "", "Operator procedure; the server has no response-procedure feature"},
	{"iso27001", "Business continuity", "server", "backup_schedule", "Enable scheduled backups and test restores"},
	{"iso27001", "Audit logging", "server", "audit_log", "Configure audit log retention"},
	{"fedramp", "Authorization level", "operator", "", "Operator procedure; the server has no impact-level feature"},
	{"fedramp", "Continuous monitoring", "operator", "", "Operator procedure; the server has no continuous-monitoring feature"},
	{"fedramp", "FIPS 140-2", "operator", "", "Operator procedure; the server has no FIPS module feature"},
	{"fedramp", "Data residency", "operator", "", "Operator procedure; the server has no data-residency feature"},
	{"fedramp", "Personnel security", "operator", "", "Operator procedure; the server has no personnel-check feature"},
	{"fedramp", "Incident response", "operator", "", "Operator procedure; the server has no incident-response feature"},
	{"fedramp", "Vulnerability scanning", "operator", "", "Operator procedure; the server has no monthly-scan tracking feature"},
	{"fedramp", "Penetration testing", "operator", "", "Operator procedure; the server has no testing tracker"},
	{"fedramp", "POA&M tracking", "operator", "", "Operator procedure; the server has no POA&M feature"},
	{"lgpd", "Legal basis", "operator", "", "Operator procedure; the server has no legal-basis tracking feature"},
	{"lgpd", "Data subject rights", "server", "data_export", "Enable data export and deletion"},
	{"lgpd", "DPO requirement", "server", "dpo_contact", "server.contact.dpo.*"},
	{"lgpd", "International transfer", "operator", "", "Operator procedure; the server has no transfer-safeguard feature"},
	{"lgpd", "Breach notification", "operator", "", "Operator procedure; the server provides security audit evidence"},
	{"lgpd", "Privacy notice", "server", "privacy_page", "/server/privacy and configured translations"},
	{"lgpd", "Consent", "server", "consent", "Configure granular consent categories"},
	{"lgpd", "Children's data", "operator", "", "Operator procedure; the server has no parental-consent feature"},
	{"pipeda", "Consent", "server", "consent", "Configure opt-in consent for non-essential processing"},
	{"pipeda", "Purpose limitation", "operator", "", "Operator procedure; the server has no purpose-limitation feature"},
	{"pipeda", "Access rights", "server", "data_export", "/users/data/export"},
	{"pipeda", "Accuracy", "server", "access_control", "Owners edit or delete their own resources"},
	{"pipeda", "Retention limits", "server", "cleanup_tasks", "Enable token_cleanup and security_cleanup"},
	{"pipeda", "Safeguards", "server", "cryptography", "Encryption at rest and in transit, hashed tokens, and audit log"},
	{"pipeda", "Openness", "server", "privacy_page", "/server/privacy"},
	{"pipeda", "Accountability", "operator", "", "Operator procedure; the server has no privacy-officer feature"},
	{"pipeda", "Breach notification", "operator", "", "Operator procedure; the server provides security audit evidence"},
	{"appi", "Purpose specification", "operator", "", "Operator procedure; the server has no purpose-specification feature"},
	{"appi", "Use limitation", "operator", "", "Operator procedure; the server has no use-limitation feature"},
	{"appi", "Proper acquisition", "operator", "", "Operator procedure; the server has no acquisition-practice feature"},
	{"appi", "Accuracy", "operator", "", "Operator procedure; the server has no accuracy-review feature"},
	{"appi", "Security control", "server", "cryptography", "Encryption at rest and in transit, hashed tokens, and audit log"},
	{"appi", "Third-party oversight", "operator", "", "Operator procedure; the server has no processor-oversight feature"},
	{"appi", "Disclosure restrictions", "server", "consent", "Gate analytics and third-party sharing on visitor consent"},
	{"appi", "Cross-border transfer", "operator", "", "Operator procedure; the server has no transfer-safeguard feature"},
	{"appi", "Breach notification", "operator", "", "Operator procedure; the server provides security audit evidence"},
	{"pdpa", "Consent", "server", "consent", "Configure opt-in consent for non-essential processing"},
	{"pdpa", "Purpose limitation", "operator", "", "Operator procedure; the server has no purpose-limitation feature"},
	{"pdpa", "Notification", "server", "privacy_page", "Consent banner and privacy page state processing purposes"},
	{"pdpa", "Access and correction", "server", "data_export", "Enable data export and owner editing"},
	{"pdpa", "Accuracy", "operator", "", "Operator procedure; the server has no accuracy-review feature"},
	{"pdpa", "Protection", "server", "cryptography", "Encryption at rest and in transit, hashed tokens, and audit log"},
	{"pdpa", "Retention limitation", "server", "cleanup_tasks", "Enable privacy and token cleanup tasks"},
	{"pdpa", "Transfer limitation", "operator", "", "Operator procedure; the server has no transfer-safeguard feature"},
	{"pdpa", "DPO requirement", "operator", "", "Operator procedure; the server has no DPO obligation tracker"},
	{"pdpa", "Breach notification", "operator", "", "Operator procedure; the server provides security audit evidence"},
}

// AssessCompliance deterministically evaluates the controls whose evidence is
// available at runtime. Evidence contains only a source key and value class.
func AssessCompliance(cfg *config.Config, db *gorm.DB, now time.Time) ComplianceAssessment {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	assessment := ComplianceAssessment{
		GeneratedAt: now,
		Standards:   make(map[string]ComplianceStandardResult, len(supportedComplianceStandards)),
		Scores:      make(map[string]*int, len(supportedComplianceStandards)),
		Findings:    []ComplianceFinding{},
	}
	for _, standard := range supportedComplianceStandards {
		enabled := cfg != nil && enabledCompliance(cfg, standard)
		result := ComplianceStandardResult{Enabled: enabled, Score: nil, Controls: []ComplianceControl{}, Findings: []ComplianceFinding{}}
		if enabled {
			pass, partial, fail := 0, 0, 0
			for _, definition := range complianceControlInventory {
				if definition.standard != standard {
					continue
				}
				control := ComplianceControl{ID: standard + "/" + normalizeComplianceLabel(definition.label), Requirement: definition.label, Kind: definition.kind, Remediation: definition.remediation}
				if definition.kind == "operator" {
					control.Status = "operator"
					result.Controls = append(result.Controls, control)
					continue
				}
				if definition.kind == "not_applicable" {
					control.Status = "not_applicable"
					control.Remediation = ""
					result.Controls = append(result.Controls, control)
					continue
				}
				status, valueClass, assessed := evaluateComplianceCheck(definition.check, cfg, db)
				control.Status = status
				if assessed {
					control.Evidence = &ComplianceEvidence{Key: complianceEvidenceKey(definition.check), ValueClass: valueClass}
					switch status {
					case "pass":
						pass++
					case "partial":
						partial++
					case "fail":
						fail++
					}
				}
				result.Controls = append(result.Controls, control)
				if status == "partial" || status == "fail" {
					severity := "medium"
					if status == "fail" {
						severity = "high"
					}
					finding := ComplianceFinding{ControlID: control.ID, Standard: standard, Requirement: control.Requirement, Status: status, Severity: severity, Evidence: *control.Evidence, Remediation: control.Remediation}
					result.Findings = append(result.Findings, finding)
				}
			}
			denominator := pass + partial + fail
			if denominator > 0 {
				score := int(math.Floor(100*float64(pass+partial/2.0)/float64(denominator) + 0.5))
				result.Score = &score
			}
			sortComplianceFindings(result.Findings)
		}
		assessment.Standards[standard] = result
		assessment.Scores[standard] = result.Score
		assessment.Findings = append(assessment.Findings, result.Findings...)
	}
	sortComplianceFindings(assessment.Findings)
	return assessment
}

func evaluateComplianceCheck(check string, cfg *config.Config, db *gorm.DB) (string, string, bool) {
	switch check {
	case "consent":
		if cfg == nil {
			return "not_assessed", "", false
		}
		if cfg.Privacy.Consent.ShowUntilAcknowledged && cfg.Privacy.Consent.ShowPreferences {
			return "pass", "enabled", true
		}
		return "fail", "disabled", true
	case "data_export", "data_deletion":
		if cfg == nil || db == nil || !cfg.Users.Enabled {
			return "fail", "disabled_or_unavailable", true
		}
		if db.Migrator().HasTable(&model.PrivacyDataRequest{}) && db.Migrator().HasTable(&model.User{}) {
			return "pass", "available", true
		}
		return "fail", "missing_record_or_account_table", true
	case "consent_tracking":
		if db == nil {
			return "fail", "database_unavailable", true
		}
		if db.Migrator().HasTable(&model.UserConsent{}) && db.Migrator().HasTable(&model.AuditLog{}) {
			return "pass", "tables_available", true
		}
		return "fail", "required_table_missing", true
	case "privacy_page":
		return "not_assessed", "", false
	case "dpo_contact":
		if cfg == nil {
			return "fail", "not_configured", true
		}
		if strings.TrimSpace(cfg.Contact.DPO.Email) != "" {
			return "pass", "configured", true
		}
		return "fail", "not_configured", true
	case "encryption":
		if cfg == nil {
			return "fail", "not_configured", true
		}
		if complianceEncryptionKeyValid(cfg.Security.EncryptionKey, cfg.Security.EncryptionKeyVersion) {
			return "pass", "configured_valid_version", true
		}
		return "fail", "missing_or_invalid_key", true
	case "audit_log":
		if db != nil && db.Migrator().HasTable(&model.AuditLog{}) {
			return "pass", "table_available", true
		}
		return "fail", "table_unavailable", true
	case "access_control":
		if cfg == nil {
			return "not_assessed", "", false
		}
		if cfg.Users.Enabled {
			return "pass", "enabled", true
		}
		return "fail", "disabled", true
	case "session_timeout", "mfa", "cardholder_data":
		return "not_assessed", "", false
	case "cve_update":
		if cfg == nil {
			return "fail", "task_missing", true
		}
		if task, ok := cfg.Scheduler.Tasks["cve_update"]; ok && task.Enabled {
			return "pass", "enabled", true
		}
		return "fail", "disabled_or_missing", true
	case "availability":
		if cfg == nil {
			return "not_assessed", "", false
		}
		if cfg.Server.APIVersion != "" {
			return "pass", "configured", true
		}
		return "fail", "missing_api_health_route_config", true
	case "password_policy":
		if cfg == nil {
			return "not_assessed", "", false
		}
		policy := cfg.Security.Password
		if policy.MinLength >= 12 && policy.MaxAgeDays == 90 && policy.RequireUppercase && policy.RequireLowercase && policy.RequireNumber && policy.RequireSpecial {
			return "pass", "policy_satisfied", true
		}
		if policy.MinLength > 0 {
			return "partial", "policy_incomplete", true
		}
		return "fail", "policy_disabled_or_unset", true
	case "data_sale_notice":
		if cfg == nil {
			return "not_assessed", "", false
		}
		return "pass", "configured_boolean", true
	case "identity_verification":
		if cfg == nil || !cfg.Users.Enabled {
			return "fail", "users_disabled", true
		}
		if cfg.Users.RequireEmailVerification {
			return "pass", "required", true
		}
		return "fail", "not_required", true
	case "cryptography":
		if cfg == nil {
			return "not_assessed", "", false
		}
		atRest := complianceEncryptionKeyValid(cfg.Security.EncryptionKey, cfg.Security.EncryptionKeyVersion)
		inTransit := cfg.Server.SSLEnabled || strings.HasPrefix(strings.ToLower(cfg.Server.PublicOrigin), "https://")
		if atRest && inTransit {
			return "pass", "at_rest_and_tls_configured", true
		}
		if atRest || inTransit {
			return "partial", "one_transport_or_storage_layer_configured", true
		}
		return "fail", "encryption_and_tls_unconfigured", true
	case "backup_schedule":
		if cfg == nil {
			return "fail", "task_missing", true
		}
		if task, ok := cfg.Scheduler.Tasks["backup_daily"]; ok && task.Enabled {
			return "partial", "scheduled_backup_enabled_restore_unverified", true
		}
		return "fail", "scheduled_backup_disabled_or_missing", true
	case "cleanup_tasks":
		if cfg == nil {
			return "not_assessed", "", false
		}
		tokenTask, tokenOK := cfg.Scheduler.Tasks["token_cleanup"]
		securityTask, securityOK := cfg.Scheduler.Tasks["security_cleanup"]
		if tokenOK && securityOK && tokenTask.Enabled && securityTask.Enabled {
			return "pass", "enabled", true
		}
		if tokenOK || securityOK {
			return "partial", "partially_enabled", true
		}
		return "fail", "tasks_missing", true
	default:
		return "not_assessed", "", false
	}
}

func complianceEncryptionKeyValid(value string, version int) bool {
	if version != 1 {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	return err == nil && len(key) == 32
}

func complianceEvidenceKey(check string) string {
	return map[string]string{
		"consent": "server.privacy.consent", "data_export": "server.users.enabled+privacy_data_requests", "data_deletion": "server.users.enabled+privacy_data_requests",
		"consent_tracking": "user_consents+audit_logs", "dpo_contact": "server.contact.dpo.email", "encryption": "server.security.encryption_key+encryption_key_version",
		"audit_log": "audit_logs", "access_control": "server.users.enabled", "cve_update": "server.scheduler.tasks.cve_update.enabled", "availability": "server.api_version",
		"password_policy": "server.security.password", "data_sale_notice": "server.privacy.data.sold", "identity_verification": "server.users.registration.require_email_verification",
		"cryptography": "server.security.encryption_key+server.ssl.enabled", "backup_schedule": "server.scheduler.tasks.backup_daily.enabled", "cleanup_tasks": "server.scheduler.tasks.token_cleanup+security_cleanup",
	}[check]
}

func normalizeComplianceLabel(label string) string {
	var output strings.Builder
	underscore := false
	for _, char := range strings.ToLower(label) {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' {
			output.WriteRune(char)
			underscore = false
			continue
		}
		if output.Len() > 0 && !underscore {
			output.WriteByte('_')
			underscore = true
		}
	}
	return strings.Trim(output.String(), "_")
}

func sortComplianceFindings(findings []ComplianceFinding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "high"
		}
		return findings[i].ControlID < findings[j].ControlID
	})
}
