package model

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type EmailTemplateDefinition struct {
	Name        string   `json:"name"`
	Subject     string   `json:"subject"`
	Description string   `json:"description"`
	Variables   []string `json:"variables"`
	Account     bool     `json:"account_email"`
}

type EmailTemplateContent struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

var emailTemplateNames = []string{
	"user_welcome", "admin_welcome", "password_reset", "email_verify", "login_alert",
	"security_alert", "mfa_reminder", "2fa_enabled", "2fa_disabled", "recovery_key_used",
	"recovery_keys_low", "password_changed", "token_regenerated", "backup_complete",
	"backup_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "scheduler_error",
	"disk_low", "database_error", "startup", "shutdown", "update_available", "update_installed",
	"update_failed", "update_staged", "breach_notification", "breach_admin_alert",
	"maintenance_recovered", "test",
}

var emailTemplateSubjects = map[string]string{
	"user_welcome":          "Welcome to {app_name}",
	"admin_welcome":         "Welcome to {app_name} - Admin Setup Complete",
	"password_reset":        "Password Reset Request - {app_name}",
	"email_verify":          "Verify Your Email - {app_name}",
	"login_alert":           "New Login Detected - {app_name}",
	"security_alert":        "Security Alert - {app_name}",
	"mfa_reminder":          "Secure Your Account - {app_name}",
	"2fa_enabled":           "Two-Factor Authentication Enabled - {app_name}",
	"2fa_disabled":          "Two-Factor Authentication Disabled - {app_name}",
	"recovery_key_used":     "Recovery Key Used - {app_name}",
	"recovery_keys_low":     "Recovery Keys Running Low - {app_name}",
	"password_changed":      "Your Password Was Changed - {app_name}",
	"token_regenerated":     "API Token Regenerated - {app_name}",
	"backup_complete":       "Backup Complete - {app_name}",
	"backup_failed":         "Backup Failed - {app_name}",
	"ssl_expiring":          "SSL Certificate Expiring - {app_name}",
	"ssl_renewed":           "SSL Certificate Renewed - {app_name}",
	"ssl_renewal_failed":    "SSL Renewal Failed - {app_name}",
	"scheduler_error":       "Scheduled Task Failed - {app_name}",
	"disk_low":              "Disk Space Low - {app_name}",
	"database_error":        "Database Connection Problem - {app_name}",
	"startup":               "{app_name} Started - {app_name}",
	"shutdown":              "{app_name} Stopped - {app_name}",
	"update_available":      "Update Available - {app_name}",
	"update_installed":      "Update Installed - {app_name}",
	"update_failed":         "Update Failed - {app_name}",
	"update_staged":         "Update Staged - {app_name}",
	"breach_notification":   "Important Security Notice - {app_name}",
	"breach_admin_alert":    "[{severity}] Security Breach Detected - {app_name}",
	"maintenance_recovered": "Maintenance Recovered - {app_name}",
	"test":                  "Test Email - {app_name}",
}

var accountEmailTemplates = map[string]bool{
	"user_welcome": true, "admin_welcome": true, "password_reset": true, "email_verify": true,
	"login_alert": true, "security_alert": true, "mfa_reminder": true, "2fa_enabled": true,
	"2fa_disabled": true, "recovery_key_used": true, "recovery_keys_low": true,
	"password_changed": true, "token_regenerated": true, "breach_notification": true,
}

var emailVariablePattern = regexp.MustCompile(`\{([a-zA-Z][a-zA-Z0-9_]*)\}`)

var globalEmailVariables = map[string]bool{
	"app_name": true, "app_url": true, "fqdn": true, "onion_url": true,
	"onion_address": true, "i2p_url": true, "i2p_address": true, "admin_email": true,
	"recipient_email": true, "recipient_username": true, "timestamp": true, "year": true,
	"project_name": true, "project_version": true, "admin_username": true,
	"login_url": true, "profile_url": true, "admin_url": true, "reset_link": true,
	"verify_link": true, "expires": true, "ip": true, "location": true,
	"device": true, "setup_link": true, "remaining_count": true, "filename": true,
	"size": true, "domain": true, "error": true, "days_until_expiry": true,
	"next_retry": true, "task_name": true, "path": true, "used_percent": true,
	"free_space": true, "threshold": true, "version": true, "mode": true,
	"reason": true, "uptime": true, "current_version": true, "new_version": true,
	"channel": true, "previous_version": true, "staged_version": true,
	"severity": true, "detection_details": true, "breach_details": true,
	"recommended_actions": true, "recovery_cause": true, "recovery_time": true,
	"status": true, "subject": true, "message": true, "tracking_id": true,
	"component": true,
}

func EmailTemplateNames() []string {
	return append([]string(nil), emailTemplateNames...)
}

func EmailTemplateDefinitionFor(name string) (EmailTemplateDefinition, bool) {
	if _, ok := emailTemplateSubjects[name]; !ok {
		return EmailTemplateDefinition{}, false
	}
	variables := make(map[string]bool, len(globalEmailVariables))
	for variable := range globalEmailVariables {
		variables[variable] = true
	}
	sorted := make([]string, 0, len(variables))
	for variable := range variables {
		sorted = append(sorted, variable)
	}
	sort.Strings(sorted)
	return EmailTemplateDefinition{Name: name, Subject: emailTemplateSubjects[name], Description: strings.ReplaceAll(name, "_", " "), Variables: sorted, Account: accountEmailTemplates[name]}, true
}

func IsEmailTemplateName(name string) bool {
	_, ok := emailTemplateSubjects[name]
	return ok
}

func ValidateEmailTemplate(name string, content EmailTemplateContent) error {
	if !IsEmailTemplateName(name) {
		return errors.New("unknown email template")
	}
	if strings.TrimSpace(content.Subject) == "" {
		return errors.New("subject cannot be empty")
	}
	if strings.TrimSpace(content.Body) == "" {
		return errors.New("body cannot be empty")
	}
	for _, value := range []string{content.Subject, content.Body} {
		if strings.ContainsAny(value, "\r\x00") {
			return errors.New("template contains an invalid control character")
		}
	}
	for _, match := range emailVariablePattern.FindAllStringSubmatch(content.Subject+"\n"+content.Body, -1) {
		if !globalEmailVariables[match[1]] {
			return fmt.Errorf("unknown variable: {%s}", match[1])
		}
	}
	if accountEmailTemplates[name] && !strings.Contains(content.Body, "{recipient_email}") {
		return errors.New("account emails must include {recipient_email}")
	}
	if accountEmailTemplates[name] {
		if !strings.Contains(content.Body, "{app_name}") || !strings.Contains(content.Body, "{fqdn}") {
			return errors.New("account emails must identify the application and FQDN")
		}
		if !strings.Contains(content.Body, "{reset_link}") && !strings.Contains(content.Body, "{verify_link}") && !strings.Contains(content.Body, "{login_url}") && !strings.Contains(content.Body, "{profile_url}") && !strings.Contains(content.Body, "{setup_link}") && !strings.Contains(content.Body, "{admin_url}") {
			return errors.New("account emails must include a visible link")
		}
	}
	return nil
}

func RenderEmailTemplate(content EmailTemplateContent, values map[string]string) EmailTemplateContent {
	return EmailTemplateContent{
		Subject: renderEmailTemplateString(content.Subject, values),
		Body:    renderEmailTemplateString(content.Body, values),
	}
}

func renderEmailTemplateString(value string, values map[string]string) string {
	return emailVariablePattern.ReplaceAllStringFunc(value, func(match string) string {
		name := strings.Trim(match, "{}")
		if replacement, ok := values[name]; ok {
			return replacement
		}
		return match
	})
}
