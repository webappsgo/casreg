package handler

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestSAMLIdentityUsesPersistentNameIDByDefault(t *testing.T) {
	identity, err := samlIdentity(config.SAMLProviderConfig{AttributeMapping: map[string]string{"username": "uid"}}, "example", &saml2.AssertionInfo{
		NameID:       "persistent-subject",
		NameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
		Values:       samlTestValues("", "account-name", "account@example.test"),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if identity.ExternalID != "persistent-subject" || identity.Username != "account-name" {
		t.Fatalf("persistent SAML identity = %+v", identity)
	}
}

func TestSAMLExternalIDFailureAuditIncludesReason(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/server/auth/saml/example/acs", nil)
	recordExternalAuthAuditReason(db, request, "saml", "example", false, "external_id_unavailable")
	var audit model.AuditLog
	if err := db.Where("action = ?", "saml.login_failed").First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	var metadata map[string]string
	if err := json.Unmarshal([]byte(audit.Metadata), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["reason"] != "external_id_unavailable" {
		t.Fatalf("SAML failure audit metadata = %#v", metadata)
	}
}

func TestSAMLIdentityUsesMappedStableExternalID(t *testing.T) {
	provider := config.SAMLProviderConfig{AttributeMapping: map[string]string{"external_id": "stable-subject", "username": "uid"}}
	for _, format := range []string{
		"urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
		"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
	} {
		identity, err := samlIdentity(provider, "example", &saml2.AssertionInfo{
			NameID: "mutable-or-transient", NameIDFormat: format,
			Values: samlTestValues("stable-123", "account-name", "account@example.test"),
		}, true)
		if err != nil {
			t.Fatalf("format %q: %v", format, err)
		}
		if identity.ExternalID != "stable-123" {
			t.Errorf("format %q external ID = %q", format, identity.ExternalID)
		}
	}
}

func TestSAMLIdentityRefusesUnstableOrMissingExternalID(t *testing.T) {
	for _, test := range []struct {
		name     string
		format   string
		provider config.SAMLProviderConfig
		values   saml2.Values
	}{
		{name: "transient without mapping", format: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"},
		{name: "email without mapping", format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
		{name: "mapped value missing", format: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient", provider: config.SAMLProviderConfig{AttributeMapping: map[string]string{"external_id": "stable-subject"}}, values: samlTestValues("", "account-name", "account@example.test")},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := samlIdentity(test.provider, "example", &saml2.AssertionInfo{NameID: "unstable", NameIDFormat: test.format, Values: test.values}, true)
			if !errors.Is(err, errSAMLExternalIDUnavailable) {
				t.Fatalf("external ID error = %v", err)
			}
		})
	}
}

func TestSAMLAssertionValidationHelpersFailClosedAndExtractReplayData(t *testing.T) {
	if samlAssertionIsSigned(nil) || assertionInResponseToMatches(nil, "request") {
		t.Fatal("nil SAML assertions were accepted")
	}
	if assertionInResponseToMatches(&saml2.AssertionInfo{}, "request") || assertionInResponseToMatches(&saml2.AssertionInfo{Assertions: []types.Assertion{{}}}, "request") {
		t.Fatal("assertion without matching SubjectConfirmation was accepted")
	}
	request := &saml2.AssertionInfo{Assertions: []types.Assertion{{Subject: &types.Subject{SubjectConfirmation: &types.SubjectConfirmation{SubjectConfirmationData: &types.SubjectConfirmationData{InResponseTo: "request"}}}}}}
	if !assertionInResponseToMatches(request, "request") || assertionInResponseToMatches(request, "other") {
		t.Fatal("SAML request correlation did not require the exact request ID")
	}
	if samlAssertionIsSigned(&saml2.AssertionInfo{Assertions: []types.Assertion{{SignatureValidated: false}}}) {
		t.Fatal("unsigned assertion was accepted")
	}
	if !samlAssertionIsSigned(&saml2.AssertionInfo{Assertions: []types.Assertion{{SignatureValidated: true}}}) || !samlAssertionIsSigned(&saml2.AssertionInfo{Assertions: []types.Assertion{{}}, ResponseSignatureValidated: true}) {
		t.Fatal("validated SAML signatures were rejected")
	}
	expires := time.Date(2027, time.January, 2, 3, 4, 5, 0, time.UTC)
	assertion := &saml2.AssertionInfo{Assertions: []types.Assertion{{ID: "assertion-1", Conditions: &types.Conditions{NotOnOrAfter: expires.Format(time.RFC3339)}}}}
	id, expiry := samlAssertionReplayData(assertion)
	if id != "assertion-1" || !expiry.Equal(expires) {
		t.Fatalf("replay data = %q, %s", id, expiry)
	}
	for _, info := range []*saml2.AssertionInfo{nil, {}, {Assertions: []types.Assertion{{}}}, {Assertions: []types.Assertion{{Conditions: &types.Conditions{NotOnOrAfter: "invalid"}}}}} {
		if id, expiry := samlAssertionReplayData(info); id != "" || !expiry.IsZero() {
			t.Errorf("invalid assertion replay data = %q, %s", id, expiry)
		}
	}
}

func TestSAMLClockSkewAndAttributeValues(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Duration
	}{
		{"30s", 30 * time.Second}, {"0s", 0}, {"invalid", 2 * time.Minute}, {"-1s", 2 * time.Minute}, {"11m", 2 * time.Minute},
	} {
		if got := samlClockSkew(config.SAMLProviderConfig{ClockSkew: test.value}); got != test.want {
			t.Errorf("samlClockSkew(%q) = %s, want %s", test.value, got, test.want)
		}
	}
	info := &saml2.AssertionInfo{Values: saml2.Values{"groups": {Values: []types.AttributeValue{{Value: " admin "}, {Value: ""}, {Value: "operators"}}}}}
	got := samlAttributeValues(info, "groups")
	if len(got) != 2 || got[0] != "admin" || got[1] != "operators" || len(samlAttributeValues(info, "missing")) != 0 || len(samlAttributeValues(nil, "groups")) != 0 {
		t.Fatalf("SAML attribute values = %#v", got)
	}
}

func samlTestValues(externalID, username, email string) saml2.Values {
	values := saml2.Values{
		"uid":   {Values: []types.AttributeValue{{Value: username}}},
		"email": {Values: []types.AttributeValue{{Value: email}}},
	}
	if externalID != "" {
		values["stable-subject"] = types.Attribute{Values: []types.AttributeValue{{Value: externalID}}}
	}
	return values
}
