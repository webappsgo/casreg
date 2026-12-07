package model

import (
	"testing"
	"time"
)

func TestOrganizationCreationCodeStatus(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		code OrganizationCreationCode
		want string
	}{
		{name: "active", code: OrganizationCreationCode{ExpiresAt: now.Add(time.Hour)}, want: "active"},
		{name: "expired", code: OrganizationCreationCode{ExpiresAt: now}, want: "expired"},
		{name: "used", code: OrganizationCreationCode{ExpiresAt: now.Add(time.Hour), UsedAt: &now}, want: "used"},
		{name: "revoked wins", code: OrganizationCreationCode{ExpiresAt: now.Add(time.Hour), UsedAt: &now, RevokedAt: &now}, want: "revoked"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := test.code.Status(now); got != test.want {
				t.Fatalf("Status() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestHashOrganizationCreationCode(t *testing.T) {
	first := HashOrganizationCreationCode("ocr_secret")
	if got := HashOrganizationCreationCode("ocr_secret"); got != first {
		t.Fatalf("same code hashes differ: %q != %q", first, got)
	}
	if got := HashOrganizationCreationCode("ocr_other"); got == first {
		t.Fatal("different codes produced the same hash")
	}
}
