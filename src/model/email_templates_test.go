package model

import (
	"strings"
	"testing"
)

func TestEmailTemplateInventoryAndAccountValidation(t *testing.T) {
	names := EmailTemplateNames()
	if len(names) != 31 || !IsEmailTemplateName("maintenance_recovered") {
		t.Fatalf("email template inventory has %d entries or lacks maintenance_recovered", len(names))
	}
	if _, ok := EmailTemplateDefinitionFor("password_reset"); !ok {
		t.Fatal("password_reset is missing from the template inventory")
	}
	if err := ValidateEmailTemplate("password_reset", EmailTemplateContent{Subject: "Reset", Body: "Hello {recipient_username}"}); err == nil || !strings.Contains(err.Error(), "recipient_email") {
		t.Fatalf("account email missing recipient address validation = %v", err)
	}
	if err := ValidateEmailTemplate("test", EmailTemplateContent{Subject: "Test", Body: "Hello {unknown}"}); err == nil || !strings.Contains(err.Error(), "unknown variable") {
		t.Fatalf("unknown variable validation = %v", err)
	}
}

func TestRenderEmailTemplateLeavesMissingVariablesIntact(t *testing.T) {
	rendered := RenderEmailTemplate(EmailTemplateContent{Subject: "Hello {app_name}", Body: "To {recipient_email}: {reset_link}"}, map[string]string{
		"app_name": "casreg", "recipient_email": "user@example.test",
	})
	if rendered.Subject != "Hello casreg" || rendered.Body != "To user@example.test: {reset_link}" {
		t.Fatalf("rendered template = %+v", rendered)
	}
}
