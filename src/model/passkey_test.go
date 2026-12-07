package model

import (
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestPasskeyChallengeIsBoundAndSingleUse(t *testing.T) {
	db := behaviorDB(t, &Passkey{}, &WebAuthnChallenge{}, &PasskeyChallenge{}, &PendingPasskey{}, &TOTPRecoveryKey{}, &RecoveryKey{}, &RecoveryAcknowledgement{}, &TOTPEnrollment{}, &TOTPSecret{})
	session := &webauthn.SessionData{Challenge: "random-challenge", UserID: []byte("user-handle")}
	challengeID, err := CreatePasskeyChallenge(db, "user", 42, "https://registry.example.com", "registry.example.com", session)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ConsumePasskeyChallenge(db, challengeID, "user", 43); err == nil {
		t.Fatal("challenge was accepted for another user")
	}
	got, origin, rpID, err := ConsumePasskeyChallenge(db, challengeID, "user", 42)
	if err != nil || got.Challenge != session.Challenge || origin != "https://registry.example.com" || rpID != "registry.example.com" {
		t.Fatalf("consumed challenge=%+v origin=%q rpID=%q error=%v", got, origin, rpID, err)
	}
	if _, _, _, err := ConsumePasskeyChallenge(db, challengeID, "user", 42); err == nil {
		t.Fatal("challenge was reusable")
	}
}

func TestPasskeyAssertionChallengeRequiresItsBindingAndIsSingleUse(t *testing.T) {
	db := behaviorDB(t, &WebAuthnChallenge{}, &PasskeyAssertionChallenge{}, &Passkey{}, &TOTPSecret{})
	session := &webauthn.SessionData{Challenge: "random-assertion-challenge", UserID: []byte("account-handle")}
	challengeID, err := CreatePasskeyAssertionChallenge(db, "reauth", "user", 42, "session-secret", "https://registry.example.com", "registry.example.com", session)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ConsumePasskeyAssertionChallenge(db, challengeID, "reauth", "other-session"); err == nil {
		t.Fatal("assertion challenge was accepted for another session")
	}
	row, got, err := ConsumePasskeyAssertionChallenge(db, challengeID, "reauth", "session-secret")
	if err != nil || row.UserType != "user" || row.UserID != 42 || got.Challenge != session.Challenge {
		t.Fatalf("challenge row=%+v session=%+v error=%v", row, got, err)
	}
	if _, _, err := ConsumePasskeyAssertionChallenge(db, challengeID, "reauth", "session-secret"); err == nil {
		t.Fatal("assertion challenge was reusable")
	}
}

func TestPasskeyReauthenticationProofIsSessionBoundAndSingleUse(t *testing.T) {
	db := behaviorDB(t, &ReauthProof{}, &PasskeyReauthProof{})
	expires := time.Now().UTC().Add(time.Minute)
	if err := StorePasskeyReauthProof(db, 12, "current-session", expires); err != nil {
		t.Fatal(err)
	}
	if err := ConsumePasskeyReauthProof(db, 12, "another-session", time.Now().UTC()); err == nil {
		t.Fatal("reauthentication proof was accepted for another session")
	}
	if err := ConsumePasskeyReauthProof(db, 12, "current-session", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := ConsumePasskeyReauthProof(db, 12, "current-session", time.Now().UTC()); err == nil {
		t.Fatal("reauthentication proof was reusable")
	}
}

func TestPasskeyRecoveryAcknowledgementActivatesCredentialOnce(t *testing.T) {
	db := behaviorDB(t, &Passkey{}, &PasskeyChallenge{}, &PendingPasskey{}, &TOTPRecoveryKey{}, &RecoveryKey{}, &RecoveryAcknowledgement{}, &TOTPEnrollment{})
	credential := &webauthn.Credential{ID: []byte("credential-id"), PublicKey: []byte("public-key"), Flags: webauthn.CredentialFlags{UserVerified: true}}
	keys, acknowledgementID, err := BeginPendingPasskey(db, "user", 7, "Laptop", credential)
	if err != nil || len(keys) != 10 || acknowledgementID == "" {
		t.Fatalf("pending registration returned %d keys and ack %q: %v", len(keys), acknowledgementID, err)
	}
	var count int64
	if err := db.Model(&Passkey{}).Where("state = ?", "active").Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("passkey became active before acknowledgement: count=%d error=%v", count, err)
	}
	if err := AcknowledgePendingPasskey(db, "user", 7, acknowledgementID, true); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&Passkey{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("acknowledged passkey count=%d error=%v", count, err)
	}
	if err := db.Model(&RecoveryKey{}).Where("user_type = ? AND user_id = ? AND state = ? AND used_at IS NULL", "user", 7, "active").Count(&count).Error; err != nil || count != 10 {
		t.Fatalf("recovery key count=%d error=%v", count, err)
	}
	if err := AcknowledgePendingPasskey(db, "user", 7, acknowledgementID, true); err == nil {
		t.Fatal("acknowledgement was reusable")
	}
}

func TestExpiredPasskeyCannotBeAcknowledged(t *testing.T) {
	db := behaviorDB(t, &Passkey{}, &PasskeyChallenge{}, &PendingPasskey{}, &TOTPRecoveryKey{}, &RecoveryKey{}, &RecoveryAcknowledgement{}, &TOTPEnrollment{})
	credential := &webauthn.Credential{ID: []byte("credential-id"), PublicKey: []byte("public-key"), Flags: webauthn.CredentialFlags{UserVerified: true}}
	_, acknowledgementID, err := BeginPendingPasskey(db, "user", 8, "Phone", credential)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&PendingPasskey{}).Where("user_id = ?", 8).Update("expires_at", time.Now().UTC().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if err := AcknowledgePendingPasskey(db, "user", 8, acknowledgementID, true); err == nil {
		t.Fatal("expired pending passkey was activated")
	}
}

func TestPasskeyRevocationIsOwnerScoped(t *testing.T) {
	db := behaviorDB(t, &Passkey{})
	passkey := Passkey{ID: "opaque-passkey-id", CredentialID: "credential-id", UserType: "user", UserID: 9, Name: "Laptop", PublicKey: "cHVibGljLWtleQ=="}
	if err := db.Create(&passkey).Error; err != nil {
		t.Fatal(err)
	}
	if err := RevokePasskey(db, "user", 10, passkey.ID); err == nil {
		t.Fatal("another user's passkey was revoked")
	}
	if err := RevokePasskey(db, "user", 9, passkey.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPasskeyRenameIsOwnerScopedAndValidatesName(t *testing.T) {
	db := behaviorDB(t, &Passkey{})
	passkey := Passkey{ID: "opaque-passkey-id", CredentialID: "credential-id", UserType: "server_admin", UserID: 9, Name: "Laptop", PublicKey: "cHVibGljLWtleQ=="}
	if err := db.Create(&passkey).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := RenamePasskey(db, "server_admin", 10, passkey.ID, "Other"); err == nil {
		t.Fatal("another administrator's passkey was renamed")
	}
	if _, err := RenamePasskey(db, "server_admin", 9, passkey.ID, "\n"); err == nil {
		t.Fatal("control characters were accepted in the passkey name")
	}
	previous, err := RenamePasskey(db, "server_admin", 9, passkey.ID, " Work key ")
	if err != nil || previous != "Laptop" {
		t.Fatalf("previous name=%q error=%v", previous, err)
	}
}
