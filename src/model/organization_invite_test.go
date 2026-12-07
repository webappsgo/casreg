package model

import (
	"testing"
	"time"
)

func TestOrganizationInvitePendingAt(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	expires := now.Add(time.Hour)
	invite := OrganizationInvite{ExpiresAt: expires}
	if !invite.PendingAt(now) {
		t.Fatal("unaccepted, unrevoked, unexpired invitation should be pending")
	}
	accepted := now
	invite.AcceptedAt = &accepted
	if invite.PendingAt(now) {
		t.Fatal("accepted invitation must not be pending")
	}
	invite.AcceptedAt = nil
	invite.RevokedAt = &accepted
	if invite.PendingAt(now) {
		t.Fatal("revoked invitation must not be pending")
	}
	invite.RevokedAt = nil
	invite.ExpiresAt = now
	if invite.PendingAt(now) {
		t.Fatal("invitation expiring now must not be pending")
	}
}
