package model

import (
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestPartialSessionRequiresAndConsumesSecondFactor(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:partial-session-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}, &UserSession{}, &AppSecret{}, &TOTPSecret{}, &TOTPEnrollment{}, &TOTPRecoveryKey{}, &PartialSession{}, &PendingPasskey{}, &PasskeyChallenge{}, &Passkey{}, &RecoveryKey{}, &RecoveryAcknowledgement{}, &WebAuthnChallenge{}); err != nil {
		t.Fatal(err)
	}
	db = db.Set("casreg:encryption_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	user := User{Username: "partial-user", Email: "partial@example.test", PasswordHash: "hash", Role: RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	secret, _, err := StartTOTPEnrollment(db, "user", user.ID, "casreg", "mfa-user")
	if err != nil {
		t.Fatal(err)
	}
	keys, acknowledgement, err := VerifyTOTPEnrollment(db, "user", user.ID, totpCodeForTest(secret, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if err := AcknowledgeTOTPRecoveryKeys(db, "user", user.ID, acknowledgement, true); err != nil {
		t.Fatal(err)
	}
	var activeSecret TOTPSecret
	if err := cleanModelDB(db).Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ?", "user", user.ID).First(&activeSecret).Error; err != nil || activeSecret.State != "active" {
		t.Fatalf("TOTP secret was not active after acknowledgement: state=%q error=%v", activeSecret.State, err)
	}
	if !VerifyTOTPSecret(db, "user", user.ID, totpCodeForTest(secret, time.Now())) {
		t.Fatal("active TOTP secret did not verify immediately after acknowledgement")
	}
	token, err := CreatePartialSession(db, "user", user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ConsumePartialSession(db, token, "totp", "000000"); err == nil {
		t.Fatal("partial session accepted an invalid TOTP code")
	}
	userType, userID, authMethod, err := ConsumePartialSession(db, token, "totp", totpCodeForTest(secret, time.Now()))
	if err != nil || userType != "user" || userID != user.ID || authMethod != "password" {
		t.Fatalf("valid second factor returned owner %q/%d via %q and error %v", userType, userID, authMethod, err)
	}
	if _, _, _, err := ConsumePartialSession(db, token, "recovery_key", keys[0]); err == nil {
		t.Fatal("partial session token was replayed")
	}
}
