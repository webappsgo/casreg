package model

import (
	"strings"
	"testing"
	"time"
)

func TestGenerateOrganizationToken(t *testing.T) {
	token, err := GenerateOrganizationToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 36 || !strings.HasPrefix(token, "org_") {
		t.Fatalf("generated token has unexpected format: %q", token)
	}
}

func TestOrganizationTokenIsActiveAt(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	expires := now.Add(time.Hour)
	token := OrganizationToken{ExpiresAt: &expires}
	if !token.IsActiveAt(now) {
		t.Fatal("unrevoked, unexpired token should be active")
	}
	revoked := now
	token.RevokedAt = &revoked
	if token.IsActiveAt(now) {
		t.Fatal("revoked token must be inactive")
	}
	token.RevokedAt = nil
	token.ExpiresAt = &now
	if token.IsActiveAt(now) {
		t.Fatal("expired token must be inactive")
	}
}
