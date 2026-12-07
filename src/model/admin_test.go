package model

import (
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/tests/testutil"
)

func TestServerAdminPasswordAndSessionSecurity(t *testing.T) {
	admin := ServerAdmin{Username: "owner", IsPrimary: true, IsActive: true}
	password := testutil.Credential(t, "")
	if err := admin.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(admin.PasswordHash, "correct") || !strings.HasPrefix(admin.PasswordHash, "$argon2id$") {
		t.Fatalf("password was not stored as an Argon2id hash")
	}
	if err := admin.CheckPassword(testutil.Credential(t, "")); err == nil {
		t.Fatal("incorrect administrator password was accepted")
	}
	if err := admin.CheckPassword(password); err != nil {
		t.Fatalf("correct administrator password rejected: %v", err)
	}
	sessionToken := testutil.Credential(t, "")
	otherSessionToken := testutil.Credential(t, "")
	if HashSessionToken(sessionToken) == sessionToken || HashSessionToken(sessionToken) == HashSessionToken(otherSessionToken) {
		t.Fatal("session token hashing is not one-way and deterministic")
	}
	now := time.Now()
	session := AdminSession{Base: Base{ID: 1}, ExpiresAt: now.Add(time.Minute)}
	if !session.IsValid(now) || session.IsValid(now.Add(time.Minute)) {
		t.Fatal("administrator session expiry was not enforced")
	}
}
