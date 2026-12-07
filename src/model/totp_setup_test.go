package model

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestValidateTOTPUsesRFC6238SixDigitCode(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if !ValidateTOTP(secret, "287082", time.Unix(59, 0)) {
		t.Fatal("RFC 6238 code at timestamp 59 was rejected")
	}
	if ValidateTOTP(secret, "287083", time.Unix(59, 0)) {
		t.Fatal("invalid authenticator code was accepted")
	}
}

func TestTOTPEnrollmentRequiresRecoveryKeyAcknowledgement(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db = db.Set("casreg:encryption_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err := db.AutoMigrate(&AppSecret{}, &TOTPSecret{}, &TOTPEnrollment{}, &TOTPRecoveryKey{}, &RecoveryKey{}, &RecoveryAcknowledgement{}, &PendingPasskey{}, &PasskeyChallenge{}, &Passkey{}, &WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	secret, uri, err := StartTOTPEnrollment(db, "server_admin", 1, "casreg", "steward")
	if err != nil || uri == "" {
		t.Fatalf("start enrollment returned uri %q and error %v", uri, err)
	}
	code := totpCodeForTest(secret, time.Now())
	recoveryKeys, acknowledgement, err := VerifyTOTPEnrollment(db, "server_admin", 1, code)
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveryKeys) != 10 || acknowledgement == "" {
		t.Fatalf("got %d recovery keys and acknowledgement %q", len(recoveryKeys), acknowledgement)
	}
	if err := AcknowledgeTOTPRecoveryKeys(db, "server_admin", 1, acknowledgement, false); err == nil {
		t.Fatal("unacknowledged recovery keys activated TOTP")
	}
	if VerifyTOTPSecret(db, "server_admin", 1, code) {
		t.Fatal("pending TOTP credential was active before acknowledgement")
	}
	if err := AcknowledgeTOTPRecoveryKeys(db, "server_admin", 1, acknowledgement, true); err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTPSecret(db, "server_admin", 1, code) {
		t.Fatal("acknowledged TOTP credential did not become active")
	}
	if !ConsumeTOTPRecoveryKey(db, "server_admin", 1, recoveryKeys[0]) {
		t.Fatal("valid recovery key was rejected")
	}
	if ConsumeTOTPRecoveryKey(db, "server_admin", 1, recoveryKeys[0]) {
		t.Fatal("recovery key was accepted a second time")
	}
	if err := AcknowledgeTOTPRecoveryKeys(db, "server_admin", 1, acknowledgement, true); err == nil {
		t.Fatal("acknowledgement ID was replayed")
	}
}

func TestTOTPRecoveryRegenerationAndDisable(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	db = db.Set("casreg:encryption_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err := db.AutoMigrate(&AppSecret{}, &TOTPSecret{}, &TOTPEnrollment{}, &TOTPRecoveryKey{}, &RecoveryKey{}, &RecoveryAcknowledgement{}, &PendingPasskey{}, &PasskeyChallenge{}, &Passkey{}, &WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	secret, _, err := StartTOTPEnrollment(db, "user", 4, "casreg", "person")
	if err != nil {
		t.Fatal(err)
	}
	keys, acknowledgement, err := VerifyTOTPEnrollment(db, "user", 4, totpCodeForTest(secret, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if err := AcknowledgeTOTPRecoveryKeys(db, "user", 4, acknowledgement, true); err != nil {
		t.Fatal(err)
	}
	enabled, err := HasEnabledTOTP(db, "user", 4)
	if err != nil || !enabled {
		t.Fatalf("enabled=%v err=%v", enabled, err)
	}
	rotated, err := RegenerateTOTPRecoveryKeys(db, "user", 4, keys[0])
	if err != nil || len(rotated) != 10 {
		t.Fatalf("regenerated %d keys: %v", len(rotated), err)
	}
	if ConsumeTOTPRecoveryKey(db, "user", 4, keys[1]) {
		t.Fatal("old recovery key remained valid after rotation")
	}
	if err := DisableTOTP(db, "user", 4, rotated[0]); err != nil {
		t.Fatal(err)
	}
	enabled, err = HasEnabledTOTP(db, "user", 4)
	if err != nil || enabled {
		t.Fatalf("disabled factor status=%v err=%v", enabled, err)
	}
	if err := DisableTOTP(db, "user", 4, "invalid"); err == nil {
		t.Fatal("invalid proof disabled TOTP")
	}
}

func totpCodeForTest(secret string, now time.Time) string {
	decoded, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, decoded)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[offset])&0x7f)<<24 | uint32(digest[offset+1])<<16 | uint32(digest[offset+2])<<8 | uint32(digest[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}
